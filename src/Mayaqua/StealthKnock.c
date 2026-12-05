// SoftEther VPN Source Code - Private Knock-HMAC Handshake & Nginx HTTP Camouflage
// Apache License, Version 2.0

#include <GlobalConst.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <Mayaqua/Mayaqua.h>

#ifdef	OS_UNIX
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif	// OS_UNIX

#define	STEALTH_NONCE_RING_SIZE			2048
#define	STEALTH_MODE_POLL_INTERVAL_MS	1000ULL

typedef struct STEALTH_NONCE_ENTRY
{
	bool Used;
	UINT64 SeenAtSec;
	UCHAR Nonce[STEALTH_KNOCK_NONCE_SIZE];
} STEALTH_NONCE_ENTRY;

static LOCK *g_stealth_lock = NULL;
static bool g_stealth_inited = false;
static bool g_has_knock_key = false;
static bool g_strict_mode = false;
static UCHAR g_knock_key[STEALTH_KNOCK_KEY_SIZE];
static UINT64 g_last_poll_tick = 0;
#ifdef	OS_UNIX
static time_t g_last_mode_mtime = 0;
static long g_last_mode_nsec = 0;
static off_t g_last_mode_size = -1;
#endif

static STEALTH_NONCE_ENTRY g_nonce_ring[STEALTH_NONCE_RING_SIZE];
static UINT g_nonce_ring_cursor = 0;

static const char g_nginx_root_html[] =
	"<!DOCTYPE html>\r\n"
	"<html lang=\"en\">\r\n"
	"<head>\r\n"
	"<meta charset=\"utf-8\">\r\n"
	"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\r\n"
	"<title>Welcome</title>\r\n"
	"<style>\r\n"
	"body{width:35em;margin:4em auto;font-family:system-ui,-apple-system,sans-serif;line-height:1.5;color:#222}\r\n"
	"h1{font-size:1.5em;font-weight:600}\r\n"
	"</style>\r\n"
	"</head>\r\n"
	"<body>\r\n"
	"<h1>Service Online</h1>\r\n"
	"<p>The web server is running normally.</p>\r\n"
	"</body>\r\n"
	"</html>\r\n";

static const char g_nginx_404_html[] =
	"<html>\r\n"
	"<head><title>404 Not Found</title></head>\r\n"
	"<body>\r\n"
	"<center><h1>404 Not Found</h1></center>\r\n"
	"<hr><center>nginx</center>\r\n"
	"</body>\r\n"
	"</html>\r\n";

static UINT64 StealthNowUnixSec(void)
{
#ifdef	OS_UNIX
	return (UINT64)time(NULL);
#else
	return (UINT64)(SystemTime64() / 1000ULL);
#endif
}

static void StealthWriteBe64(UCHAR dst[8], UINT64 val)
{
	dst[0] = (UCHAR)((val >> 56) & 0xFF);
	dst[1] = (UCHAR)((val >> 48) & 0xFF);
	dst[2] = (UCHAR)((val >> 40) & 0xFF);
	dst[3] = (UCHAR)((val >> 32) & 0xFF);
	dst[4] = (UCHAR)((val >> 24) & 0xFF);
	dst[5] = (UCHAR)((val >> 16) & 0xFF);
	dst[6] = (UCHAR)((val >> 8) & 0xFF);
	dst[7] = (UCHAR)(val & 0xFF);
}

static UINT64 StealthReadBe64(const UCHAR src[8])
{
	return ((UINT64)src[0] << 56)
		| ((UINT64)src[1] << 48)
		| ((UINT64)src[2] << 40)
		| ((UINT64)src[3] << 32)
		| ((UINT64)src[4] << 24)
		| ((UINT64)src[5] << 16)
		| ((UINT64)src[6] << 8)
		| ((UINT64)src[7]);
}

static void StealthTrimAsciiWs(char *s)
{
	UINT len, start = 0, i;
	if (s == NULL)
	{
		return;
	}
	len = StrLen(s);
	while (start < len && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n'))
	{
		start++;
	}
	while (len > start && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
	{
		len--;
	}
	if (start > 0)
	{
		for (i = 0; i < len - start; i++)
		{
			s[i] = s[start + i];
		}
	}
	s[len - start] = '\0';
}

static int StealthHexNibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

static bool StealthDecodeHex32(const char *s, UINT len, UCHAR out[32])
{
	UINT i;
	if (len != 64)
	{
		return false;
	}
	for (i = 0; i < 32; i++)
	{
		int hi = StealthHexNibble(s[i * 2]);
		int lo = StealthHexNibble(s[i * 2 + 1]);
		if (hi < 0 || lo < 0)
		{
			return false;
		}
		out[i] = (UCHAR)((hi << 4) | lo);
	}
	return true;
}

static void StealthHmacSha256(UCHAR dst[32], const UCHAR *key, UINT key_len, const void *data, UINT data_len)
{
	UCHAR k_block[64];
	UCHAR ipad[64];
	UCHAR opad[64];
	UCHAR inner_hash[32];
	UCHAR outer_in[64 + 32];
	UCHAR *inner_in;
	UINT i;

	Zero(k_block, sizeof(k_block));
	if (key_len > 64)
	{
		Sha2_256(k_block, (void *)key, key_len);
	}
	else if (key_len > 0)
	{
		Copy(k_block, (void *)key, key_len);
	}

	for (i = 0; i < 64; i++)
	{
		ipad[i] = k_block[i] ^ 0x36;
		opad[i] = k_block[i] ^ 0x5c;
	}

	inner_in = MallocFast(64 + data_len);
	Copy(inner_in, ipad, 64);
	if (data_len > 0 && data != NULL)
	{
		Copy(inner_in + 64, (void *)data, data_len);
	}
	Sha2_256(inner_hash, inner_in, 64 + data_len);
	Zero(inner_in, 64 + data_len);
	Free(inner_in);

	Copy(outer_in, opad, 64);
	Copy(outer_in + 64, inner_hash, 32);
	Sha2_256(dst, outer_in, sizeof(outer_in));

	Zero(k_block, sizeof(k_block));
	Zero(ipad, sizeof(ipad));
	Zero(opad, sizeof(opad));
	Zero(inner_hash, sizeof(inner_hash));
	Zero(outer_in, sizeof(outer_in));
}

static void StealthLoadKeyUnlocked(void)
{
#ifdef	OS_UNIX
	UCHAR raw[128];
	int fd;
	ssize_t n;

	if (g_has_knock_key)
	{
		return;
	}

	fd = open(STEALTH_KNOCK_KEY_PATH, O_RDONLY);
	if (fd < 0)
	{
		return;
	}

	Zero(raw, sizeof(raw));
	n = read(fd, raw, sizeof(raw) - 1);
	close(fd);

	if (n == (ssize_t)STEALTH_KNOCK_KEY_SIZE)
	{
		Copy(g_knock_key, raw, STEALTH_KNOCK_KEY_SIZE);
		g_has_knock_key = true;
	}
	else if (n >= 64)
	{
		char text[128];
		Copy(text, raw, (UINT)n);
		text[n] = '\0';
		StealthTrimAsciiWs(text);
		if (StealthDecodeHex32(text, StrLen(text), g_knock_key))
		{
			g_has_knock_key = true;
		}
		Zero(text, sizeof(text));
	}

	Zero(raw, sizeof(raw));
#endif
}

static void StealthRefreshStateUnlocked(bool force)
{
#ifdef	OS_UNIX
	UINT64 now_tick = Tick64();
	struct stat st;

	if (!force && g_last_poll_tick != 0 && (now_tick - g_last_poll_tick) < STEALTH_MODE_POLL_INTERVAL_MS)
	{
		return;
	}
	g_last_poll_tick = now_tick;

	if (!g_has_knock_key)
	{
		StealthLoadKeyUnlocked();
	}

	if (!g_has_knock_key)
	{
		g_strict_mode = false;
		return;
	}

	if (stat(STEALTH_KNOCK_MODE_PATH, &st) != 0)
	{
		g_strict_mode = false;
		g_last_mode_mtime = 0;
		g_last_mode_nsec = 0;
		g_last_mode_size = -1;
		return;
	}

	{
		long mtime_nsec = 0;
#ifdef	UNIX_LINUX
		mtime_nsec = (long)st.st_mtim.tv_nsec;
#endif
		if (force || st.st_mtime != g_last_mode_mtime || mtime_nsec != g_last_mode_nsec || st.st_size != g_last_mode_size)
		{
			int fd = open(STEALTH_KNOCK_MODE_PATH, O_RDONLY);
			if (fd >= 0)
			{
				char mode_buf[64];
				ssize_t r;
				Zero(mode_buf, sizeof(mode_buf));
				r = read(fd, mode_buf, sizeof(mode_buf) - 1);
				close(fd);
				if (r > 0)
				{
					mode_buf[r] = '\0';
					StealthTrimAsciiWs(mode_buf);
					g_strict_mode = (StrCmpi(mode_buf, "strict") == 0);
				}
				else
				{
					g_strict_mode = false;
				}
				g_last_mode_mtime = st.st_mtime;
				g_last_mode_nsec = mtime_nsec;
				g_last_mode_size = st.st_size;
			}
		}
	}
#else
	(void)force;
#endif
}

void StealthKnockInit(void)
{
	if (g_stealth_inited)
	{
		return;
	}
	g_stealth_lock = NewLock();
	Zero(g_knock_key, sizeof(g_knock_key));
	Zero(g_nonce_ring, sizeof(g_nonce_ring));
	g_nonce_ring_cursor = 0;
	g_has_knock_key = false;
	g_strict_mode = false;
	g_last_poll_tick = 0;

	Lock(g_stealth_lock);
	{
		StealthRefreshStateUnlocked(true);
	}
	Unlock(g_stealth_lock);

	g_stealth_inited = true;
}

void StealthKnockFree(void)
{
	if (!g_stealth_inited)
	{
		return;
	}
	g_stealth_inited = false;
	Zero(g_knock_key, sizeof(g_knock_key));
	Zero(g_nonce_ring, sizeof(g_nonce_ring));
	g_has_knock_key = false;
	g_strict_mode = false;
	if (g_stealth_lock != NULL)
	{
		DeleteLock(g_stealth_lock);
		g_stealth_lock = NULL;
	}
}

bool StealthKnockHasKey(void)
{
	bool ret;
	if (!g_stealth_inited || g_stealth_lock == NULL)
	{
		return false;
	}
	Lock(g_stealth_lock);
	{
		StealthRefreshStateUnlocked(false);
		ret = g_has_knock_key;
	}
	Unlock(g_stealth_lock);
	return ret;
}

bool StealthKnockIsStrict(void)
{
	bool ret;
	if (!g_stealth_inited || g_stealth_lock == NULL)
	{
		return false;
	}
	Lock(g_stealth_lock);
	{
		StealthRefreshStateUnlocked(false);
		ret = (g_has_knock_key && g_strict_mode);
	}
	Unlock(g_stealth_lock);
	return ret;
}

void StealthFormatHostHeader(SOCK *s, char *dst, UINT dst_size)
{
	char base_host[256];
	if (dst == NULL || dst_size == 0)
	{
		return;
	}
	dst[0] = '\0';
	if (s == NULL)
	{
		return;
	}

	Zero(base_host, sizeof(base_host));
	if (!IsEmptyStr(s->SniHostname))
	{
		StrCpy(base_host, sizeof(base_host), s->SniHostname);
	}
	else
	{
		IPToStr(base_host, sizeof(base_host), &s->RemoteIP);
	}

	if (s->RemotePort != 0 && s->RemotePort != 443)
	{
		Format(dst, dst_size, "%s:%u", base_host, s->RemotePort);
	}
	else
	{
		StrCpy(dst, dst_size, base_host);
	}
}

static bool StealthComputeKnockMac(
	const UCHAR key[STEALTH_KNOCK_KEY_SIZE],
	const char *method,
	const char *path,
	const char *host,
	const UCHAR *prefix_bytes,
	UINT prefix_len,
	UCHAR out_mac[STEALTH_KNOCK_MAC_SIZE])
{
	char method_norm[32];
	char host_norm[256];
	UINT tag_len, method_len, path_len, host_len, total_len, offset, i;
	UCHAR *msg;

	if (method == NULL || path == NULL || host == NULL || prefix_bytes == NULL)
	{
		return false;
	}

	StrCpy(method_norm, sizeof(method_norm), (char *)method);
	StealthTrimAsciiWs(method_norm);
	for (i = 0; method_norm[i] != '\0'; i++)
	{
		if (method_norm[i] >= 'a' && method_norm[i] <= 'z')
		{
			method_norm[i] = (char)(method_norm[i] - 'a' + 'A');
		}
	}

	StrCpy(host_norm, sizeof(host_norm), (char *)host);
	StealthTrimAsciiWs(host_norm);
	for (i = 0; host_norm[i] != '\0'; i++)
	{
		if (host_norm[i] >= 'A' && host_norm[i] <= 'Z')
		{
			host_norm[i] = (char)(host_norm[i] - 'A' + 'a');
		}
	}

	method_len = StrLen(method_norm);
	path_len = StrLen((char *)path);
	host_len = StrLen(host_norm);
	if (method_len == 0 || path_len == 0 || host_len == 0 || path_len > 256)
	{
		return false;
	}

	tag_len = StrLen(STEALTH_KNOCK_DOMAIN_TAG);
	total_len = (tag_len + 1) + (method_len + 1) + (path_len + 1) + (host_len + 1) + prefix_len;
	msg = MallocFast(total_len);

	offset = 0;
	Copy(msg + offset, STEALTH_KNOCK_DOMAIN_TAG, tag_len);
	offset += tag_len;
	msg[offset++] = 0;

	Copy(msg + offset, method_norm, method_len);
	offset += method_len;
	msg[offset++] = 0;

	Copy(msg + offset, (void *)path, path_len);
	offset += path_len;
	msg[offset++] = 0;

	Copy(msg + offset, host_norm, host_len);
	offset += host_len;
	msg[offset++] = 0;

	Copy(msg + offset, (void *)prefix_bytes, prefix_len);
	offset += prefix_len;

	StealthHmacSha256(out_mac, key, STEALTH_KNOCK_KEY_SIZE, msg, total_len);
	Zero(msg, total_len);
	Free(msg);
	return true;
}

UCHAR *StealthKnockBuildInitBody(const char *method, const char *path, const char *host, UINT *out_size)
{
	UCHAR key_copy[STEALTH_KNOCK_KEY_SIZE];
	bool has_key = false;
	UINT pad_len, prefix_len, total_len;
	UINT64 now_sec;
	UCHAR *buf;

	if (out_size != NULL)
	{
		*out_size = 0;
	}
	if (!g_stealth_inited || g_stealth_lock == NULL || out_size == NULL)
	{
		return NULL;
	}

	Lock(g_stealth_lock);
	{
		StealthRefreshStateUnlocked(false);
		if (g_has_knock_key)
		{
			Copy(key_copy, g_knock_key, STEALTH_KNOCK_KEY_SIZE);
			has_key = true;
		}
	}
	Unlock(g_stealth_lock);

	if (!has_key)
	{
		return NULL;
	}

	pad_len = STEALTH_KNOCK_MIN_PAD + (Rand32() % (STEALTH_KNOCK_MAX_PAD - STEALTH_KNOCK_MIN_PAD + 1));
	prefix_len = STEALTH_KNOCK_TS_SIZE + STEALTH_KNOCK_NONCE_SIZE + pad_len;
	total_len = prefix_len + STEALTH_KNOCK_MAC_SIZE;

	buf = Malloc(total_len);
	now_sec = StealthNowUnixSec();
	StealthWriteBe64(buf, now_sec);
	Rand(buf + STEALTH_KNOCK_TS_SIZE, STEALTH_KNOCK_NONCE_SIZE + pad_len);

	if (!StealthComputeKnockMac(key_copy, method, path, host, buf, prefix_len, buf + prefix_len))
	{
		Zero(key_copy, sizeof(key_copy));
		Zero(buf, total_len);
		Free(buf);
		return NULL;
	}

	Zero(key_copy, sizeof(key_copy));
	*out_size = total_len;
	return buf;
}

bool StealthKnockVerifyInitBody(const char *method, const char *path, const char *host, const UCHAR *body, UINT body_size)
{
	UCHAR key_copy[STEALTH_KNOCK_KEY_SIZE];
	UCHAR expected_mac[STEALTH_KNOCK_MAC_SIZE];
	const UCHAR *wire_mac;
	const UCHAR *wire_nonce;
	bool has_key = false;
	bool accepted = false;
	UINT prefix_len, i;
	UINT64 ts_sec, now_sec, skew;
	UCHAR diff = 0;

	if (!g_stealth_inited || g_stealth_lock == NULL || body == NULL)
	{
		return false;
	}
	if (body_size < STEALTH_KNOCK_MIN_BODY || body_size > STEALTH_KNOCK_MAX_BODY)
	{
		return false;
	}

	ts_sec = StealthReadBe64(body);
	now_sec = StealthNowUnixSec();
	skew = (now_sec >= ts_sec) ? (now_sec - ts_sec) : (ts_sec - now_sec);
	if (skew > STEALTH_KNOCK_SKEW_SEC)
	{
		return false;
	}

	Lock(g_stealth_lock);
	{
		StealthRefreshStateUnlocked(false);
		if (g_has_knock_key)
		{
			Copy(key_copy, g_knock_key, STEALTH_KNOCK_KEY_SIZE);
			has_key = true;
		}
	}
	Unlock(g_stealth_lock);

	if (!has_key)
	{
		return false;
	}

	prefix_len = body_size - STEALTH_KNOCK_MAC_SIZE;
	if (!StealthComputeKnockMac(key_copy, method, path, host, body, prefix_len, expected_mac))
	{
		Zero(key_copy, sizeof(key_copy));
		return false;
	}
	Zero(key_copy, sizeof(key_copy));

	wire_mac = body + prefix_len;
	for (i = 0; i < STEALTH_KNOCK_MAC_SIZE; i++)
	{
		diff |= (UCHAR)(expected_mac[i] ^ wire_mac[i]);
	}
	Zero(expected_mac, sizeof(expected_mac));
	if (diff != 0)
	{
		return false;
	}

	wire_nonce = body + STEALTH_KNOCK_TS_SIZE;
	Lock(g_stealth_lock);
	{
		bool replay = false;
		UINT64 replay_ttl = STEALTH_KNOCK_SKEW_SEC * 2ULL + 15ULL;

		for (i = 0; i < STEALTH_NONCE_RING_SIZE; i++)
		{
			STEALTH_NONCE_ENTRY *e = &g_nonce_ring[i];
			if (e->Used && (now_sec >= e->SeenAtSec ? (now_sec - e->SeenAtSec) : 0ULL) <= replay_ttl)
			{
				UCHAR ndiff = 0;
				UINT j;
				for (j = 0; j < STEALTH_KNOCK_NONCE_SIZE; j++)
				{
					ndiff |= (UCHAR)(e->Nonce[j] ^ wire_nonce[j]);
				}
				if (ndiff == 0)
				{
					replay = true;
					break;
				}
			}
		}

		if (!replay)
		{
			STEALTH_NONCE_ENTRY *slot = &g_nonce_ring[g_nonce_ring_cursor];
			slot->Used = true;
			slot->SeenAtSec = now_sec;
			Copy(slot->Nonce, (void *)wire_nonce, STEALTH_KNOCK_NONCE_SIZE);
			g_nonce_ring_cursor = (g_nonce_ring_cursor + 1) % STEALTH_NONCE_RING_SIZE;
			accepted = true;
		}
	}
	Unlock(g_stealth_lock);

	return accepted;
}

static bool HttpSendNginxStatic(SOCK *s, const char *code, const char *reason, const char *html, bool head_only)
{
	HTTP_HEADER *h;
	char date_str[MAX_SIZE];
	char len_str[64];
	UINT body_len;
	bool ret;

	if (s == NULL || code == NULL || reason == NULL || html == NULL)
	{
		return false;
	}

	body_len = StrLen((char *)html);
	GetHttpDateStr(date_str, sizeof(date_str), SystemTime64());
	ToStr(len_str, body_len);

	h = NewHttpHeader("HTTP/1.1", (char *)code, (char *)reason);
	AddHttpValue(h, NewHttpValue("Server", "nginx"));
	AddHttpValue(h, NewHttpValue("Date", date_str));
	AddHttpValue(h, NewHttpValue("Content-Type", "text/html; charset=utf-8"));
	AddHttpValue(h, NewHttpValue("Content-Length", len_str));
	AddHttpValue(h, NewHttpValue("Connection", "keep-alive"));

	if (head_only)
	{
		ret = PostHttp(s, h, NULL, 0);
	}
	else
	{
		ret = PostHttp(s, h, (void *)html, body_len);
	}

	FreeHttpHeader(h);
	return ret;
}

bool HttpSendNginxRoot(SOCK *s, bool head_only)
{
	return HttpSendNginxStatic(s, "200", "OK", g_nginx_root_html, head_only);
}

bool HttpSendNginxNotFound(SOCK *s, bool head_only)
{
	return HttpSendNginxStatic(s, "404", "Not Found", g_nginx_404_html, head_only);
}
