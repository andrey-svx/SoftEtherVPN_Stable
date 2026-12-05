// SoftEther VPN Source Code - Regulator & In-Band Stealth Telemetry Module
// Apache License, Version 2.0

#include "CedarPch.h"

#ifdef	OS_UNIX
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#endif	// OS_UNIX

#define	REG_TELEM_DIR					"/run/softether-telemetry"
#define	REG_TELEM_EVENTS_FILE			"/run/softether-telemetry/events.jsonl"
#define	REG_TELEM_EVENTS_BAK			"/run/softether-telemetry/events.jsonl.1"
#define	REG_TELEM_CLIENT_FILE			"/run/softether-telemetry/client_telem.jsonl"
#define	REG_TELEM_CLIENT_BAK			"/run/softether-telemetry/client_telem.jsonl.1"
#define	REG_TELEM_RELAY_STATS_FILE		"/run/softether-telemetry/relay_stats.json"
#define	REG_SLOT_KEY_PATH				"/var/lib/systemd/softether-slot.key"

#define	REG_MAX_TMPFS_FILE_BYTES		(512 * 1024)
#define	REG_TELEM_CLIENT_STRIDE			448
#define	REG_TELEM_CLIENT_MAX_FRAGS		4
#define	REG_TELEM_CLIENT_MAX_BYTES		(REG_TELEM_CLIENT_STRIDE * REG_TELEM_CLIENT_MAX_FRAGS)

#define	REG_TELEM_RELAY_STRIDE			416
#define	REG_TELEM_RELAY_MAX_FRAGS		5
#define	REG_TELEM_RELAY_MAX_BYTES		(REG_TELEM_RELAY_STRIDE * REG_TELEM_RELAY_MAX_FRAGS)
#define	REG_RELAY_REASM_SLOTS			8

#define	REG_RELAY_QUEUE_CAP				384
#define	REG_AUTHED_IP_CAP				64
#define	REG_AUTHED_IP_TTL_MS			(10 * 60 * 1000)
#define	REG_TELEM_MIN_INTERVAL_MS		15000
#define	REG_SLOT_STAT_INTERVAL_MS		60000

typedef struct REG_CLIENT_REASM
{
	USHORT MsgId;
	UCHAR FragTotal;
	UCHAR GotMask;
	UINT LastFragLen;
	UINT64 StartedTick;
	UINT64 LastAcceptedTick;
	UINT BurstLeft;
	UCHAR Buf[REG_TELEM_CLIENT_MAX_BYTES];
} REG_CLIENT_REASM;

typedef struct REG_RELAY_ITEM
{
	UCHAR FrameType;
	USHORT PayloadLen;
	UCHAR Payload[REG_KP_MAX_PAYLOAD_SIZE];
} REG_RELAY_ITEM;

typedef struct REG_RELAY_REASM_ENTRY
{
	bool Active;
	USHORT RelayMsgId;
	char SlotHex[13];
	char SnonceHex[13];
	UINT ClientTsSec;
	UCHAR FragTotal;
	UCHAR GotMask;
	UINT LastFragLen;
	UINT64 StartedTick;
	UCHAR Buf[REG_TELEM_RELAY_MAX_BYTES];
} REG_RELAY_REASM_ENTRY;

typedef struct REG_AUTHED_IP_ENTRY
{
	bool Valid;
	IP Ip;
	UINT64 LastAuthedTick;
} REG_AUTHED_IP_ENTRY;

static LOCK *g_reg_lock = NULL;
static LOCK *g_file_lock = NULL;
static LOCK *g_authed_ip_lock = NULL;
static bool g_reg_initialized = false;
static volatile bool g_is_exit_node = false;
static volatile UINT64 g_last_link_srv_tick = 0;

static UCHAR g_slot_key[32];
static REG_RELAY_ITEM g_relay_ring[REG_RELAY_QUEUE_CAP];
static UINT g_relay_head = 0;
static UINT g_relay_count = 0;
static USHORT g_next_relay_msg_id = 1;
static UINT64 g_relayed_events_total = 0;
static UINT64 g_relayed_telem_total = 0;
static UINT64 g_last_stats_write_tick = 0;

static REG_RELAY_REASM_ENTRY g_relay_reasm[REG_RELAY_REASM_SLOTS];
static REG_AUTHED_IP_ENTRY g_authed_ips[REG_AUTHED_IP_CAP];

static const char g_b64u_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char g_hex_table[] = "0123456789abcdef";

static UINT RegNowUnixSec(void)
{
#ifdef	OS_UNIX
	return (UINT)time(NULL);
#else
	return (UINT)(SystemTime64() / 1000ULL + 32400ULL);
#endif
}

static void RegBytesToHexLower(char *dst, const UCHAR *src, UINT len)
{
	UINT i;
	for (i = 0; i < len; i++)
	{
		dst[i * 2] = g_hex_table[(src[i] >> 4) & 0x0F];
		dst[i * 2 + 1] = g_hex_table[src[i] & 0x0F];
	}
	dst[len * 2] = '\0';
}

static UINT RegBase64UrlEncode(char *dst, UINT dst_cap, const UCHAR *src, UINT src_len)
{
	UINT i = 0, o = 0;
	if (dst_cap == 0)
	{
		return 0;
	}
	while (i + 3 <= src_len)
	{
		UINT v = ((UINT)src[i] << 16) | ((UINT)src[i + 1] << 8) | (UINT)src[i + 2];
		if (o + 4 >= dst_cap) break;
		dst[o++] = g_b64u_table[(v >> 18) & 0x3F];
		dst[o++] = g_b64u_table[(v >> 12) & 0x3F];
		dst[o++] = g_b64u_table[(v >> 6) & 0x3F];
		dst[o++] = g_b64u_table[v & 0x3F];
		i += 3;
	}
	if (i < src_len && o + 4 < dst_cap)
	{
		UINT rem = src_len - i;
		UINT v = (UINT)src[i] << 16;
		if (rem == 2)
		{
			v |= ((UINT)src[i + 1] << 8);
		}
		dst[o++] = g_b64u_table[(v >> 18) & 0x3F];
		dst[o++] = g_b64u_table[(v >> 12) & 0x3F];
		if (rem == 2)
		{
			dst[o++] = g_b64u_table[(v >> 6) & 0x3F];
		}
	}
	dst[o] = '\0';
	return o;
}

static void RegHmacSha256(UCHAR dst[32], const UCHAR *key, UINT key_len, const void *data, UINT data_len)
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
	Free(inner_in);

	Copy(outer_in, opad, 64);
	Copy(outer_in + 64, inner_hash, 32);
	Sha2_256(dst, outer_in, sizeof(outer_in));

	Zero(k_block, sizeof(k_block));
	Zero(ipad, sizeof(ipad));
	Zero(opad, sizeof(opad));
}

static UINT RegComputeCheck32(const UCHAR header8[8], const UCHAR *payload, UINT payload_len)
{
	UCHAR digest[32];
	UCHAR buf[8 + REG_KP_MAX_PAYLOAD_SIZE];
	if (payload_len > REG_KP_MAX_PAYLOAD_SIZE)
	{
		return 0;
	}
	Copy(buf, (void *)header8, 8);
	if (payload_len > 0 && payload != NULL)
	{
		Copy(buf + 8, (void *)payload, payload_len);
	}
	Sha2_256(digest, buf, 8 + payload_len);
	return READ_UINT(digest);
}

static void RegLoadOrInitSlotKey(void)
{
#ifdef	OS_UNIX
	int fd = open(REG_SLOT_KEY_PATH, O_RDONLY);
	if (fd >= 0)
	{
		ssize_t r = read(fd, g_slot_key, sizeof(g_slot_key));
		close(fd);
		if (r == (ssize_t)sizeof(g_slot_key))
		{
			return;
		}
	}

	Rand(g_slot_key, sizeof(g_slot_key));
	fd = open(REG_SLOT_KEY_PATH, O_WRONLY | O_CREAT | O_EXCL, 0400);
	if (fd >= 0)
	{
		(void)fchmod(fd, 0400);
		if (write(fd, g_slot_key, sizeof(g_slot_key)) == (ssize_t)sizeof(g_slot_key))
		{
			(void)fsync(fd);
		}
		close(fd);
	}
#else
	Rand(g_slot_key, sizeof(g_slot_key));
#endif
}

static void RegEnsureRuntimeDir(void)
{
#ifdef	OS_UNIX
	if (mkdir(REG_TELEM_DIR, 0700) == 0)
	{
		(void)chmod(REG_TELEM_DIR, 0700);
	}
#endif
}

static void RegAppendTmpfsLineUnlocked(const char *path, const char *bak_path, const char *line, UINT line_len)
{
#ifdef	OS_UNIX
	struct stat st;
	int fd;
	if (line == NULL || line_len == 0)
	{
		return;
	}
	RegEnsureRuntimeDir();
	if (stat(path, &st) == 0 && st.st_size >= REG_MAX_TMPFS_FILE_BYTES)
	{
		(void)unlink(bak_path);
		(void)rename(path, bak_path);
	}
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd >= 0)
	{
		(void)fchmod(fd, 0600);
		(void)write(fd, line, line_len);
		if (line[line_len - 1] != '\n')
		{
			(void)write(fd, "\n", 1);
		}
		close(fd);
	}
#else
	(void)path;
	(void)bak_path;
	(void)line;
	(void)line_len;
#endif
}

static void RegWriteRelayStatsMaybe(UINT64 now)
{
#ifdef	OS_UNIX
	char tmp_path[128];
	char json[256];
	UINT64 rel_ev = 0, rel_tm = 0;
	UINT q_cnt = 0, authed_cnt = 0, i;
	int fd;

	if (g_is_exit_node)
	{
		return;
	}
	if (g_last_stats_write_tick != 0 && now < g_last_stats_write_tick + 5000)
	{
		return;
	}
	g_last_stats_write_tick = now;

	Lock(g_reg_lock);
	{
		rel_ev = g_relayed_events_total;
		rel_tm = g_relayed_telem_total;
		q_cnt = g_relay_count;
	}
	Unlock(g_reg_lock);

	Lock(g_authed_ip_lock);
	{
		for (i = 0; i < REG_AUTHED_IP_CAP; i++)
		{
			if (g_authed_ips[i].Valid && (now <= g_authed_ips[i].LastAuthedTick + REG_AUTHED_IP_TTL_MS))
			{
				authed_cnt++;
			}
		}
	}
	Unlock(g_authed_ip_lock);

	Format(json, sizeof(json),
		"{\"relayed_events\":%I64u,\"relayed_telem\":%I64u,\"queued\":%u,\"authed_ips\":%u}\n",
		rel_ev, rel_tm, q_cnt, authed_cnt);

	Lock(g_file_lock);
	{
		RegEnsureRuntimeDir();
		Format(tmp_path, sizeof(tmp_path), "%s.tmp", REG_TELEM_RELAY_STATS_FILE);
		fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd >= 0)
		{
			(void)fchmod(fd, 0600);
			(void)write(fd, json, StrLen(json));
			close(fd);
			(void)rename(tmp_path, REG_TELEM_RELAY_STATS_FILE);
		}
	}
	Unlock(g_file_lock);
#else
	(void)now;
#endif
}

static void RegEnqueueRelayItem(UCHAR frame_type, const void *payload, UINT payload_len)
{
	if (g_reg_lock == NULL || payload == NULL || payload_len == 0 || payload_len > REG_KP_MAX_PAYLOAD_SIZE)
	{
		return;
	}
	Lock(g_reg_lock);
	{
		UINT idx;
		if (g_relay_count >= REG_RELAY_QUEUE_CAP)
		{
			// Drop oldest item to preserve bounded RAM
			g_relay_head = (g_relay_head + 1) % REG_RELAY_QUEUE_CAP;
			g_relay_count--;
		}
		idx = (g_relay_head + g_relay_count) % REG_RELAY_QUEUE_CAP;
		g_relay_ring[idx].FrameType = frame_type;
		g_relay_ring[idx].PayloadLen = (USHORT)payload_len;
		Copy(g_relay_ring[idx].Payload, (void *)payload, payload_len);
		g_relay_count++;
	}
	Unlock(g_reg_lock);
}

static void RegRecordOrRelayEventLine(SESSION *s, const char *line)
{
	UINT len;
	bool is_exit;
	if (line == NULL)
	{
		return;
	}
	len = StrLen((char *)line);
	if (len == 0 || len > 460)
	{
		return;
	}

	is_exit = g_is_exit_node;
	if (!is_exit && s != NULL && s->Hub != NULL && s->Hub->EnableSecureNAT)
	{
		g_is_exit_node = true;
		is_exit = true;
	}

	if (is_exit)
	{
		if (g_file_lock != NULL)
		{
			Lock(g_file_lock);
			RegAppendTmpfsLineUnlocked(REG_TELEM_EVENTS_FILE, REG_TELEM_EVENTS_BAK, line, len);
			Unlock(g_file_lock);
		}
	}
	else
	{
		RegEnqueueRelayItem(REG_KP_TYPE_RELAY_EVENT, line, len);
	}
}

static void RegWriteControlKeepAliveToFifo(SESSION *s, TCPSOCK *ts, UCHAR frame_type, const UCHAR *payload, UINT payload_len)
{
	UCHAR frame[REG_KP_MAX_FRAME_SIZE];
	UCHAR rand_byte = 0;
	UINT min_total, extra_pad, total_size, check32;
	UINT magic_be, size_be;

	if (s == NULL || ts == NULL || payload_len > REG_KP_MAX_PAYLOAD_SIZE)
	{
		return;
	}

	WRITE_UINT(frame + 0, REG_KP_MAGIC);
	frame[4] = REG_KP_VERSION;
	frame[5] = frame_type;
	WRITE_USHORT(frame + 6, (USHORT)payload_len);
	check32 = RegComputeCheck32(frame, payload, payload_len);
	WRITE_UINT(frame + 8, check32);

	if (payload_len > 0 && payload != NULL)
	{
		Copy(frame + REG_KP_HEADER_SIZE, (void *)payload, payload_len);
	}

	Rand(&rand_byte, 1);
	min_total = REG_KP_HEADER_SIZE + payload_len;
	extra_pad = 16 + ((UINT)rand_byte % 81);
	total_size = min_total + extra_pad;
	if (total_size < REG_KP_MIN_FRAME_SIZE)
	{
		total_size = REG_KP_MIN_FRAME_SIZE;
	}
	if (total_size > REG_KP_MAX_FRAME_SIZE)
	{
		total_size = REG_KP_MAX_FRAME_SIZE;
	}

	if (total_size > min_total)
	{
		Rand(frame + min_total, total_size - min_total);
	}

	magic_be = Endian32(KEEP_ALIVE_MAGIC);
	size_be = Endian32(total_size);
	WriteSendFifo(s, ts, &magic_be, sizeof(UINT));
	WriteSendFifo(s, ts, &size_be, sizeof(UINT));
	WriteSendFifo(s, ts, frame, total_size);

	s->TotalSendSize += sizeof(UINT) * 2 + total_size;
	s->TotalSendSizeReal += sizeof(UINT) * 2 + total_size;
}

const char *RegTelemCloseReasonName(UCHAR code)
{
	switch (code)
	{
	case REG_CLOSE_NONE:			return "none";
	case REG_CLOSE_PEER_FIN:		return "peer_fin";
	case REG_CLOSE_PEER_RST:		return "peer_rst";
	case REG_CLOSE_IDLE_TIMEOUT:	return "idle_timeout";
	case REG_CLOSE_FRAME_DESYNC:	return "frame_desync";
	case REG_CLOSE_TOO_MANY_CONN:	return "too_many_conn";
	case REG_CLOSE_SSL_ERROR:		return "ssl_error";
	case REG_CLOSE_SEND_ERROR:		return "send_error";
	case REG_CLOSE_SERVER_HALT:		return "server_halt";
	case REG_CLOSE_CASCADE_DROP:	return "cascade_drop";
	default:						return "other";
	}
}

static bool RegIsCascadeServerSession(SESSION *s)
{
	return (s != NULL && s->ServerMode && s->NormalClient && s->IsBridgeMode && !s->InProcMode) ? true : false;
}

static bool RegIsEndUserClientSession(SESSION *s)
{
	return (s != NULL && s->ServerMode && s->NormalClient && !s->IsBridgeMode && !s->InProcMode) ? true : false;
}

static const char *RegSessionRoleStr(SESSION *s)
{
	if (s == NULL) return "unknown";
	if (RegIsCascadeServerSession(s)) return "cascade_srv";
	if (s->LinkModeClient) return "cascade_cli";
	if (RegIsEndUserClientSession(s)) return "client";
	return "internal";
}

static bool RegIsTrackedSession(SESSION *s)
{
	if (s == NULL) return false;
	if (s->InProcMode || s->SecureNATMode || s->BridgeMode || s->L3SwitchMode || s->LinkModeServer) return false;
	return (RegIsEndUserClientSession(s) || RegIsCascadeServerSession(s) || s->LinkModeClient) ? true : false;
}

static void RegReadLiveTcpInfo(SOCK *sock, UINT *rtt_ms_out, UINT *retrans_out)
{
	*rtt_ms_out = 0;
	*retrans_out = 0;
	if (sock == NULL)
	{
		return;
	}
	if (sock->LastTcpRttMs != 0 || sock->LastTcpRetrans != 0)
	{
		*rtt_ms_out = sock->LastTcpRttMs;
		*retrans_out = sock->LastTcpRetrans;
		return;
	}
#ifdef	UNIX_LINUX
	if (sock->socket != INVALID_SOCKET)
	{
		struct tcp_info ti;
		socklen_t len = sizeof(ti);
		Zero(&ti, sizeof(ti));
		if (getsockopt(sock->socket, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0)
		{
			*rtt_ms_out = ti.tcpi_rtt / 1000;
			*retrans_out = ti.tcpi_total_retrans;
		}
	}
#endif
}

void RegTelemInit(void)
{
	if (g_reg_initialized)
	{
		return;
	}
	g_reg_lock = NewLock();
	g_file_lock = NewLock();
	g_authed_ip_lock = NewLock();
	Zero(g_relay_ring, sizeof(g_relay_ring));
	Zero(g_relay_reasm, sizeof(g_relay_reasm));
	Zero(g_authed_ips, sizeof(g_authed_ips));
	g_relay_head = 0;
	g_relay_count = 0;
	g_next_relay_msg_id = 1;
	g_is_exit_node = false;
	g_last_link_srv_tick = 0;
	RegLoadOrInitSlotKey();
	RegEnsureRuntimeDir();
	g_reg_initialized = true;
}

void RegTelemFree(void)
{
	if (!g_reg_initialized)
	{
		return;
	}
	g_reg_initialized = false;
	Zero(g_slot_key, sizeof(g_slot_key));
	DeleteLock(g_reg_lock);
	DeleteLock(g_file_lock);
	DeleteLock(g_authed_ip_lock);
	g_reg_lock = NULL;
	g_file_lock = NULL;
	g_authed_ip_lock = NULL;
}

void RegTelemMarkExitNode(void)
{
	g_is_exit_node = true;
}

bool RegTelemIsExitNode(void)
{
	return g_is_exit_node;
}

void RegTelemNoteLinkServerActivity(UINT64 now)
{
	g_last_link_srv_tick = now;
}

bool RegTelemIsCascadeHealthy(UINT64 now)
{
	UINT64 last = g_last_link_srv_tick;
	if (g_is_exit_node)
	{
		return true;
	}
	if (last != 0 && now <= last + 30000)
	{
		return true;
	}
	return false;
}

void RegTelemRegisterAuthedIp(IP *ip)
{
	UINT i, oldest_idx = 0;
	UINT64 now, oldest_tick = 0xFFFFFFFFFFFFFFFFULL;

	if (!g_reg_initialized || ip == NULL || IsZeroIp(ip))
	{
		return;
	}
	now = Tick64();

	Lock(g_authed_ip_lock);
	{
		for (i = 0; i < REG_AUTHED_IP_CAP; i++)
		{
			if (g_authed_ips[i].Valid && CmpIpAddr(&g_authed_ips[i].Ip, ip) == 0)
			{
				g_authed_ips[i].LastAuthedTick = now;
				Unlock(g_authed_ip_lock);
				return;
			}
			if (!g_authed_ips[i].Valid)
			{
				oldest_idx = i;
				oldest_tick = 0;
			}
			else if (g_authed_ips[i].LastAuthedTick < oldest_tick)
			{
				oldest_idx = i;
				oldest_tick = g_authed_ips[i].LastAuthedTick;
			}
		}
		g_authed_ips[oldest_idx].Valid = true;
		Copy(&g_authed_ips[oldest_idx].Ip, ip, sizeof(IP));
		g_authed_ips[oldest_idx].LastAuthedTick = now;
	}
	Unlock(g_authed_ip_lock);
}

bool RegTelemIsAuthedIp(IP *ip)
{
	UINT i;
	UINT64 now;
	bool found = false;

	if (!g_reg_initialized || ip == NULL || IsZeroIp(ip))
	{
		return false;
	}
	now = Tick64();

	Lock(g_authed_ip_lock);
	{
		for (i = 0; i < REG_AUTHED_IP_CAP; i++)
		{
			if (g_authed_ips[i].Valid && CmpIpAddr(&g_authed_ips[i].Ip, ip) == 0)
			{
				if (now <= g_authed_ips[i].LastAuthedTick + REG_AUTHED_IP_TTL_MS)
				{
					found = true;
				}
				else
				{
					g_authed_ips[i].Valid = false;
				}
				break;
			}
		}
	}
	Unlock(g_authed_ip_lock);

	return found;
}

void RegTelemInitSession(SESSION *s)
{
	UCHAR digest[32];
	char lower_user[MAX_USERNAME_LEN + 1];
	char line[440];
	UINT ts_sec;

	if (!g_reg_initialized || !RegIsTrackedSession(s))
	{
		return;
	}

	if (s->LinkModeClient || (s->Hub != NULL && s->Hub->EnableSecureNAT))
	{
		g_is_exit_node = true;
	}

	// Compute shared session_nonce = hex(SHA256(SessionKey)[0..5])
	Sha2_256(digest, s->SessionKey, SHA1_SIZE);
	RegBytesToHexLower(s->SessionNonce, digest, 6);

	// Compute anonymized consumer_slot = hex(HMAC-SHA256(slot_key, lowercase(user))[0..5])
	Zero(lower_user, sizeof(lower_user));
	if (!IsEmptyStr(s->UserNameReal))
	{
		StrCpy(lower_user, sizeof(lower_user), s->UserNameReal);
	}
	else if (s->Username != NULL)
	{
		StrCpy(lower_user, sizeof(lower_user), s->Username);
	}
	else if (s->LinkModeClient)
	{
		StrCpy(lower_user, sizeof(lower_user), "_cascade_client_");
	}
	StrLower(lower_user);
	RegHmacSha256(digest, g_slot_key, sizeof(g_slot_key), lower_user, StrLen(lower_user));
	RegBytesToHexLower(s->ConsumerSlot, digest, 6);

	s->NextConnSeq = 0;
	s->RegAqmDropsTotal = 0;
	s->RegAqmDropsReported = 0;
	s->PrevCloseReason = REG_CLOSE_NONE;
	s->PrevCloseReportLeft = 0;
	s->PrevCloseRxAgeMs = 0;
	s->LastClientRoamingTick = 0;
	s->LastSlotStatTick = Tick64();

	if (RegIsEndUserClientSession(s))
	{
		REG_CLIENT_REASM *reasm = ZeroMalloc(sizeof(REG_CLIENT_REASM));
		reasm->BurstLeft = 2;
		s->TelemReasm = reasm;

		if (s->Timeout < REG_SESSION_TIMEOUT_BASE_MS)
		{
			s->Timeout = REG_SESSION_TIMEOUT_BASE_MS;
		}
	}

	ts_sec = RegNowUnixSec();
	Format(line, sizeof(line),
		"{\"ts\":%u,\"node\":\"%s\",\"ev\":\"sess_start\",\"role\":\"%s\",\"slot\":\"%s\",\"snonce\":\"%s\",\"max_tcp\":%u,\"qos\":%u,\"mss\":%u}",
		ts_sec,
		g_is_exit_node ? "b" : "a",
		RegSessionRoleStr(s),
		s->ConsumerSlot,
		s->SessionNonce,
		s->MaxConnection,
		s->QoS ? 1 : 0,
		s->AdjustMss);
	RegRecordOrRelayEventLine(s, line);
}

void RegTelemCleanupSession(SESSION *s)
{
	if (s == NULL)
	{
		return;
	}
	if (s->TelemReasm != NULL)
	{
		Free(s->TelemReasm);
		s->TelemReasm = NULL;
	}
}

void RegTelemOnTcpSockEstablished(SESSION *s, TCPSOCK *ts, bool is_additional)
{
	char line[440];
	UINT ts_sec, active_tcp = 1;

	if (!g_reg_initialized || s == NULL || ts == NULL || !RegIsTrackedSession(s))
	{
		return;
	}

	if (s->SessionNonce[0] == '\0')
	{
		RegTelemInitSession(s);
	}

	ts->ConnSeq = ++s->NextConnSeq;
	ts->CloseLogged = false;

	if (is_additional)
	{
		if (RegIsEndUserClientSession(s))
		{
			s->LastClientRoamingTick = Tick64();
			s->Timeout = REG_SESSION_TIMEOUT_ROAM_MS;
		}
		if (s->Connection != NULL && s->Connection->Tcp != NULL && s->Connection->Tcp->TcpSockList != NULL)
		{
			active_tcp = LIST_NUM(s->Connection->Tcp->TcpSockList);
		}
		ts_sec = RegNowUnixSec();
		Format(line, sizeof(line),
			"{\"ts\":%u,\"node\":\"%s\",\"ev\":\"sess_add_tcp\",\"role\":\"%s\",\"slot\":\"%s\",\"snonce\":\"%s\",\"cseq\":%u,\"prev_rc\":%u,\"act_tcp\":%u}",
			ts_sec,
			g_is_exit_node ? "b" : "a",
			RegSessionRoleStr(s),
			s->ConsumerSlot,
			s->SessionNonce,
			ts->ConnSeq,
			(UINT)s->PrevCloseReason,
			active_tcp);
		RegRecordOrRelayEventLine(s, line);
	}
}

void RegTelemOnTcpSockClosing(SESSION *s, TCPSOCK *ts, UCHAR explicit_reason)
{
	UCHAR reason;
	UINT64 now, rx_age_ms, life_ms;
	UINT rtt_ms = 0, retrans = 0, rem_tcp = 0, ts_sec, cseq;
	char line[460];

	if (!g_reg_initialized || ts == NULL)
	{
		return;
	}
	if (ts->CloseLogged)
	{
		return;
	}
	ts->CloseLogged = true;

	if (s == NULL || !RegIsTrackedSession(s) || s->SessionNonce[0] == '\0')
	{
		return;
	}

	now = Tick64();
	reason = explicit_reason;
	if (reason == REG_CLOSE_NONE && ts->Sock != NULL)
	{
		reason = ts->Sock->LastDisconnectReason;
	}
	if (reason == REG_CLOSE_NONE)
	{
		if (s->Halt)
		{
			reason = REG_CLOSE_SERVER_HALT;
		}
		else if (RegIsCascadeServerSession(s) || s->LinkModeClient)
		{
			reason = REG_CLOSE_CASCADE_DROP;
		}
		else
		{
			reason = REG_CLOSE_PEER_FIN;
		}
	}

	RegReadLiveTcpInfo(ts->Sock, &rtt_ms, &retrans);

	rx_age_ms = (now > ts->LastRecvTime && ts->LastRecvTime != 0) ? (now - ts->LastRecvTime) : 0;
	life_ms = (now > ts->EstablishedTick && ts->EstablishedTick != 0) ? (now - ts->EstablishedTick) : 0;

	s->PrevCloseReason = reason;
	s->PrevCloseRxAgeMs = (rx_age_ms > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (UINT)rx_age_ms;
	s->PrevCloseReportLeft = 2;

	if (s->Connection != NULL && s->Connection->Tcp != NULL && s->Connection->Tcp->TcpSockList != NULL)
	{
		UINT cur = LIST_NUM(s->Connection->Tcp->TcpSockList);
		rem_tcp = (cur > 0) ? (cur - 1) : 0;
	}

	cseq = (ts->ClientConnSeq != 0) ? (UINT)ts->ClientConnSeq : ts->ConnSeq;
	ts_sec = RegNowUnixSec();
	Format(line, sizeof(line),
		"{\"ts\":%u,\"node\":\"%s\",\"ev\":\"sock_close\",\"role\":\"%s\",\"slot\":\"%s\",\"snonce\":\"%s\",\"cseq\":%u,\"reason\":\"%s\",\"rcode\":%u,\"rx_age_ms\":%u,\"life_ms\":%u,\"rtt_ms\":%u,\"retrans\":%u,\"aqm_drops\":%u,\"rem_tcp\":%u}",
		ts_sec,
		g_is_exit_node ? "b" : "a",
		RegSessionRoleStr(s),
		s->ConsumerSlot,
		s->SessionNonce,
		cseq,
		RegTelemCloseReasonName(reason),
		(UINT)reason,
		(UINT)MIN(rx_age_ms, 9999999ULL),
		(UINT)MIN(life_ms, 999999999ULL),
		rtt_ms,
		retrans,
		s->RegAqmDropsTotal,
		rem_tcp);
	RegRecordOrRelayEventLine(s, line);
}

void RegTelemOnSessionEnding(SESSION *s, UCHAR reason)
{
	char line[440];
	UINT64 now, dur_sec;
	UINT ts_sec;

	if (!g_reg_initialized || s == NULL || !RegIsTrackedSession(s) || s->SessionNonce[0] == '\0')
	{
		return;
	}
	if (s->EndLogged)
	{
		return;
	}
	s->EndLogged = true;

	if (reason == REG_CLOSE_NONE)
	{
		reason = (s->PrevCloseReason != REG_CLOSE_NONE) ? s->PrevCloseReason : REG_CLOSE_SERVER_HALT;
	}

	now = Tick64();
	dur_sec = (now > s->CreatedTime && s->CreatedTime != 0) ? ((now - s->CreatedTime) / 1000ULL) : 0;
	ts_sec = RegNowUnixSec();

	Format(line, sizeof(line),
		"{\"ts\":%u,\"node\":\"%s\",\"ev\":\"sess_end\",\"role\":\"%s\",\"slot\":\"%s\",\"snonce\":\"%s\",\"reason\":\"%s\",\"rcode\":%u,\"dur_s\":%u,\"disconn\":%u,\"aqm_drops\":%u,\"tx_b\":%I64u,\"rx_b\":%I64u}",
		ts_sec,
		g_is_exit_node ? "b" : "a",
		RegSessionRoleStr(s),
		s->ConsumerSlot,
		s->SessionNonce,
		RegTelemCloseReasonName(reason),
		(UINT)reason,
		(UINT)MIN(dur_sec, 99999999ULL),
		s->NumDisconnected,
		s->RegAqmDropsTotal,
		s->TotalSendSize,
		s->TotalRecvSize);
	RegRecordOrRelayEventLine(s, line);
}

void RegTelemMaybeEmitSlotStat(SESSION *s, UINT64 now)
{
	char line[440];
	UINT ts_sec, act_tcp = 0;

	if (!g_reg_initialized || !RegIsEndUserClientSession(s) || s->SessionNonce[0] == '\0')
	{
		return;
	}
	if (now < s->LastSlotStatTick + REG_SLOT_STAT_INTERVAL_MS)
	{
		return;
	}
	s->LastSlotStatTick = now;

	if (s->Connection != NULL && s->Connection->Tcp != NULL && s->Connection->Tcp->TcpSockList != NULL)
	{
		LockList(s->Connection->Tcp->TcpSockList);
		act_tcp = LIST_NUM(s->Connection->Tcp->TcpSockList);
		UnlockList(s->Connection->Tcp->TcpSockList);
	}

	ts_sec = RegNowUnixSec();
	Format(line, sizeof(line),
		"{\"ts\":%u,\"node\":\"%s\",\"ev\":\"slot_stat\",\"slot\":\"%s\",\"snonce\":\"%s\",\"act_tcp\":%u,\"max_tcp\":%u,\"tmo_s\":%u,\"aqm_drops\":%u,\"disconn\":%u,\"tx_b\":%I64u,\"rx_b\":%I64u}",
		ts_sec,
		g_is_exit_node ? "b" : "a",
		s->ConsumerSlot,
		s->SessionNonce,
		act_tcp,
		s->MaxConnection,
		s->Timeout / 1000,
		s->RegAqmDropsTotal,
		s->NumDisconnected,
		s->TotalSendSize,
		s->TotalRecvSize);
	RegRecordOrRelayEventLine(s, line);
}

void RegTelemApplySessionAqm(SESSION *s, CONNECTION *c, UINT64 now)
{
	if (s == NULL || c == NULL || c->SendBlocks == NULL)
	{
		return;
	}
	if (!RegIsEndUserClientSession(s))
	{
		return;
	}

	while (c->SendBlocks->num_item > 0)
	{
		BLOCK *head = (BLOCK *)PeekQueue(c->SendBlocks);
		bool over_bytes, over_sojourn;
		if (head == NULL)
		{
			break;
		}
		over_bytes = (c->CurrentSendQueueSize > REG_AQM_BULK_QUEUE_SOFT_BYTES && c->SendBlocks->num_item > 2);
		over_sojourn = (head->EnqueueTick != 0 && now > head->EnqueueTick &&
			(now - head->EnqueueTick) > REG_AQM_MAX_SOJOURN_MS &&
			c->SendBlocks->num_item > 4);
		if (!over_bytes && !over_sojourn)
		{
			break;
		}
		head = (BLOCK *)GetNext(c->SendBlocks);
		if (head == NULL)
		{
			break;
		}
		if (c->CurrentSendQueueSize >= head->Size)
		{
			c->CurrentSendQueueSize -= head->Size;
		}
		else
		{
			c->CurrentSendQueueSize = 0;
		}
		s->RegAqmDropsTotal++;
		FreeBlock(head);
	}
}

void RegTelemUpdateAdaptiveTimeout(SESSION *s, UINT64 now)
{
	if (!RegIsEndUserClientSession(s))
	{
		return;
	}
	if (s->LastClientRoamingTick != 0 && now <= s->LastClientRoamingTick + REG_ROAM_HOLD_DURATION_MS)
	{
		s->Timeout = REG_SESSION_TIMEOUT_ROAM_MS;
	}
	else if (s->Timeout < REG_SESSION_TIMEOUT_BASE_MS)
	{
		s->Timeout = REG_SESSION_TIMEOUT_BASE_MS;
	}
	else if (s->Timeout > REG_SESSION_TIMEOUT_BASE_MS && s->LastClientRoamingTick != 0 &&
		now > s->LastClientRoamingTick + REG_ROAM_HOLD_DURATION_MS)
	{
		s->Timeout = REG_SESSION_TIMEOUT_BASE_MS;
	}
}

static void RegQueueClientTelemForCascade(SESSION *s, const UCHAR *blob, UINT blob_len)
{
	UINT client_ts_sec;
	const UCHAR *enc_body;
	UINT enc_len;
	UCHAR frag_total, frag_idx;
	USHORT relay_id;

	// Minimum valid client blob: client_ts_sec(4) + epk(32) + nonce(12) + ct_and_tag(>=17) = 65 bytes
	if (s == NULL || blob == NULL || blob_len < 65 || blob_len > REG_TELEM_CLIENT_MAX_BYTES)
	{
		return;
	}

	client_ts_sec = READ_UINT(blob);
	enc_body = blob + 4;
	enc_len = blob_len - 4;

	if (g_is_exit_node)
	{
		// Direct write if client connected straight to exit node
		char epk_b64[64], nonce_b64[32], ct_b64[2600], line[3000];
		UINT rx_ts = RegNowUnixSec();
		RegBase64UrlEncode(epk_b64, sizeof(epk_b64), enc_body, 32);
		RegBase64UrlEncode(nonce_b64, sizeof(nonce_b64), enc_body + 32, 12);
		RegBase64UrlEncode(ct_b64, sizeof(ct_b64), enc_body + 44, enc_len - 44);
		Format(line, sizeof(line),
			"{\"slot\":\"%s\",\"snonce\":\"%s\",\"ts\":%u,\"rx_ts\":%u,\"epk\":\"%s\",\"nonce\":\"%s\",\"ct\":\"%s\"}",
			s->ConsumerSlot, s->SessionNonce, client_ts_sec, rx_ts, epk_b64, nonce_b64, ct_b64);
		Lock(g_file_lock);
		RegAppendTmpfsLineUnlocked(REG_TELEM_CLIENT_FILE, REG_TELEM_CLIENT_BAK, line, StrLen(line));
		Unlock(g_file_lock);
		return;
	}

	frag_total = (UCHAR)((enc_len + REG_TELEM_RELAY_STRIDE - 1) / REG_TELEM_RELAY_STRIDE);
	if (frag_total == 0 || frag_total > REG_TELEM_RELAY_MAX_FRAGS)
	{
		return;
	}

	Lock(g_reg_lock);
	relay_id = g_next_relay_msg_id++;
	if (g_next_relay_msg_id == 0) g_next_relay_msg_id = 1;
	Unlock(g_reg_lock);

	for (frag_idx = 0; frag_idx < frag_total; frag_idx++)
	{
		UCHAR pkt[32 + REG_TELEM_RELAY_STRIDE];
		UINT offset = (UINT)frag_idx * REG_TELEM_RELAY_STRIDE;
		UINT chunk_len = MIN(REG_TELEM_RELAY_STRIDE, enc_len - offset);

		Zero(pkt, 32);
		Copy(pkt + 0, s->ConsumerSlot, MIN(12, StrLen(s->ConsumerSlot)));
		Copy(pkt + 12, s->SessionNonce, MIN(12, StrLen(s->SessionNonce)));
		WRITE_UINT(pkt + 24, client_ts_sec);
		WRITE_USHORT(pkt + 28, relay_id);
		pkt[30] = frag_idx;
		pkt[31] = frag_total;
		Copy(pkt + 32, (void *)(enc_body + offset), chunk_len);

		RegEnqueueRelayItem(REG_KP_TYPE_RELAY_TELEM, pkt, 32 + chunk_len);
	}
}

static void RegHandleClientTelemFrame(SESSION *s, const UCHAR *payload, UINT payload_len, UINT64 now)
{
	REG_CLIENT_REASM *r;
	USHORT msg_id;
	UCHAR frag_idx, frag_total;
	UINT chunk_len, offset;

	if (s == NULL || s->TelemReasm == NULL || payload_len < 5)
	{
		return;
	}
	r = (REG_CLIENT_REASM *)s->TelemReasm;

	msg_id = READ_USHORT(payload + 0);
	frag_idx = payload[2];
	frag_total = payload[3];
	chunk_len = payload_len - 4;

	if (frag_total == 0 || frag_total > REG_TELEM_CLIENT_MAX_FRAGS ||
		frag_idx >= frag_total || chunk_len == 0 || chunk_len > REG_TELEM_CLIENT_STRIDE)
	{
		return;
	}
	if (frag_idx + 1 < frag_total && chunk_len != REG_TELEM_CLIENT_STRIDE)
	{
		return;
	}

	// Per-session rate limit
	if (r->BurstLeft == 0 && r->LastAcceptedTick != 0 && now < r->LastAcceptedTick + REG_TELEM_MIN_INTERVAL_MS)
	{
		return;
	}

	if (r->MsgId != msg_id || r->FragTotal != frag_total || (now > r->StartedTick + 15000))
	{
		r->MsgId = msg_id;
		r->FragTotal = frag_total;
		r->GotMask = 0;
		r->LastFragLen = 0;
		r->StartedTick = now;
	}

	offset = (UINT)frag_idx * REG_TELEM_CLIENT_STRIDE;
	if (offset + chunk_len > REG_TELEM_CLIENT_MAX_BYTES)
	{
		return;
	}
	Copy(r->Buf + offset, (void *)(payload + 4), chunk_len);
	r->GotMask |= (UCHAR)(1U << frag_idx);
	if (frag_idx + 1 == frag_total)
	{
		r->LastFragLen = chunk_len;
	}

	if (r->GotMask == (UCHAR)((1U << frag_total) - 1U) && r->LastFragLen > 0)
	{
		UINT total_len = ((UINT)(frag_total - 1) * REG_TELEM_CLIENT_STRIDE) + r->LastFragLen;
		r->GotMask = 0;
		r->LastAcceptedTick = now;
		if (r->BurstLeft > 0)
		{
			r->BurstLeft--;
		}
		RegQueueClientTelemForCascade(s, r->Buf, total_len);
	}
}

static void RegHandleRelayTelemFrame(const UCHAR *payload, UINT payload_len, UINT64 now)
{
	USHORT relay_id;
	UINT client_ts_sec, chunk_len, offset, i, target_idx = 0;
	UCHAR frag_idx, frag_total;
	UINT64 oldest_tick = 0xFFFFFFFFFFFFFFFFULL;
	char slot_hex[13], snonce_hex[13];
	UCHAR finished_buf[REG_TELEM_RELAY_MAX_BYTES];
	UINT finished_len = 0;
	bool completed = false;

	if (payload_len <= 32)
	{
		return;
	}
	chunk_len = payload_len - 32;
	if (chunk_len > REG_TELEM_RELAY_STRIDE)
	{
		return;
	}

	Copy(slot_hex, (void *)(payload + 0), 12);
	slot_hex[12] = '\0';
	Copy(snonce_hex, (void *)(payload + 12), 12);
	snonce_hex[12] = '\0';
	client_ts_sec = READ_UINT(payload + 24);
	relay_id = READ_USHORT(payload + 28);
	frag_idx = payload[30];
	frag_total = payload[31];

	if (frag_total == 0 || frag_total > REG_TELEM_RELAY_MAX_FRAGS || frag_idx >= frag_total)
	{
		return;
	}
	if (frag_idx + 1 < frag_total && chunk_len != REG_TELEM_RELAY_STRIDE)
	{
		return;
	}

	g_is_exit_node = true;

	Lock(g_reg_lock);
	{
		bool found = false;
		for (i = 0; i < REG_RELAY_REASM_SLOTS; i++)
		{
			REG_RELAY_REASM_ENTRY *e = &g_relay_reasm[i];
			if (e->Active && e->RelayMsgId == relay_id &&
				Cmp(e->SlotHex, slot_hex, 12) == 0 &&
				(now <= e->StartedTick + 30000))
			{
				target_idx = i;
				found = true;
				break;
			}
			if (!e->Active)
			{
				target_idx = i;
				oldest_tick = 0;
			}
			else if (e->StartedTick < oldest_tick)
			{
				target_idx = i;
				oldest_tick = e->StartedTick;
			}
		}

		REG_RELAY_REASM_ENTRY *e = &g_relay_reasm[target_idx];
		if (!found)
		{
			Zero(e, sizeof(*e));
			e->Active = true;
			e->RelayMsgId = relay_id;
			Copy(e->SlotHex, slot_hex, 13);
			Copy(e->SnonceHex, snonce_hex, 13);
			e->ClientTsSec = client_ts_sec;
			e->FragTotal = frag_total;
			e->StartedTick = now;
		}

		offset = (UINT)frag_idx * REG_TELEM_RELAY_STRIDE;
		if (offset + chunk_len <= REG_TELEM_RELAY_MAX_BYTES)
		{
			Copy(e->Buf + offset, (void *)(payload + 32), chunk_len);
			e->GotMask |= (UCHAR)(1U << frag_idx);
			if (frag_idx + 1 == frag_total)
			{
				e->LastFragLen = chunk_len;
			}
			if (e->GotMask == (UCHAR)((1U << frag_total) - 1U) && e->LastFragLen > 0)
			{
				finished_len = ((UINT)(frag_total - 1) * REG_TELEM_RELAY_STRIDE) + e->LastFragLen;
				if (finished_len >= 61 && finished_len <= REG_TELEM_RELAY_MAX_BYTES)
				{
					Copy(finished_buf, e->Buf, finished_len);
					completed = true;
				}
				e->Active = false;
			}
		}
	}
	Unlock(g_reg_lock);

	if (completed && g_file_lock != NULL)
	{
		char epk_b64[64], nonce_b64[32], ct_b64[2600], line[3000];
		UINT rx_ts = RegNowUnixSec();
		RegBase64UrlEncode(epk_b64, sizeof(epk_b64), finished_buf, 32);
		RegBase64UrlEncode(nonce_b64, sizeof(nonce_b64), finished_buf + 32, 12);
		RegBase64UrlEncode(ct_b64, sizeof(ct_b64), finished_buf + 44, finished_len - 44);
		Format(line, sizeof(line),
			"{\"slot\":\"%s\",\"snonce\":\"%s\",\"ts\":%u,\"rx_ts\":%u,\"epk\":\"%s\",\"nonce\":\"%s\",\"ct\":\"%s\"}",
			slot_hex, snonce_hex, client_ts_sec, rx_ts, epk_b64, nonce_b64, ct_b64);

		Lock(g_file_lock);
		RegAppendTmpfsLineUnlocked(REG_TELEM_CLIENT_FILE, REG_TELEM_CLIENT_BAK, line, StrLen(line));
		Unlock(g_file_lock);
	}
}

bool RegTelemHandleKeepAlivePayload(SESSION *s, CONNECTION *c, TCPSOCK *ts, UCHAR *payload, UINT payload_size, UINT64 now)
{
	UINT magic, check_rx, check_calc;
	UCHAR ver, ftype;
	USHORT plen;
	const UCHAR *body;

	(void)c;
	if (!g_reg_initialized || payload == NULL || payload_size < REG_KP_HEADER_SIZE)
	{
		return false;
	}

	magic = READ_UINT(payload + 0);
	if (magic != REG_KP_MAGIC)
	{
		return false;
	}

	ver = payload[4];
	ftype = payload[5];
	plen = READ_USHORT(payload + 6);
	check_rx = READ_UINT(payload + 8);

	if (ver != REG_KP_VERSION || plen > REG_KP_MAX_PAYLOAD_SIZE || (UINT)(REG_KP_HEADER_SIZE + plen) > payload_size)
	{
		return true;
	}

	body = payload + REG_KP_HEADER_SIZE;
	check_calc = RegComputeCheck32(payload, body, plen);
	if (check_rx != check_calc)
	{
		return true;
	}

	switch (ftype)
	{
	case REG_KP_TYPE_PING:
		if (s != NULL && ts != NULL && s->ServerMode && plen >= 16)
		{
			UCHAR rbyte = 0;
			UINT hold_ms;
			UCHAR cflags = body[14];

			ts->ClientConnSeq = READ_USHORT(body + 12);
			if ((cflags & 0x03) != 0 && RegIsEndUserClientSession(s))
			{
				s->LastClientRoamingTick = now;
				s->Timeout = REG_SESSION_TIMEOUT_ROAM_MS;
			}

			Rand(&rbyte, 1);
			hold_ms = 5 + ((UINT)rbyte % 31); // Stealth hold 5..35 ms when idle

			ts->PendingPong = true;
			ts->PendingPongSeq = READ_UINT(body + 0);
			ts->PendingPongClientTxMs = READ_UINT64(body + 4);
			ts->PendingPongRxTick = now;
			ts->PendingPongSendAfterTick = now + (UINT64)hold_ms;
		}
		break;

	case REG_KP_TYPE_TELEM:
		if (RegIsEndUserClientSession(s))
		{
			if (s->SessionNonce[0] == '\0')
			{
				RegTelemInitSession(s);
			}
			RegHandleClientTelemFrame(s, body, plen, now);
		}
		break;

	case REG_KP_TYPE_RELAY_TELEM:
		if (s != NULL && s->LinkModeClient)
		{
			RegHandleRelayTelemFrame(body, plen, now);
		}
		break;

	case REG_KP_TYPE_RELAY_EVENT:
		if (s != NULL && s->LinkModeClient && plen > 0 && plen <= 460 && g_file_lock != NULL)
		{
			g_is_exit_node = true;
			Lock(g_file_lock);
			RegAppendTmpfsLineUnlocked(REG_TELEM_EVENTS_FILE, REG_TELEM_EVENTS_BAK, (const char *)body, plen);
			Unlock(g_file_lock);
		}
		break;

	default:
		break;
	}

	return true;
}

static void RegBuildAndWritePong(SESSION *s, CONNECTION *c, TCPSOCK *ts, UINT64 now)
{
	UCHAR pong[32];
	UINT64 hold64;
	UINT send_q_bytes = 0, prio_q_bytes = 0, max_late = 0, aqm_delta = 0;
	UCHAR active_tcp = 1, tmo_sec = 35, prev_rc = 0, sflags = 0;
	USHORT prev_rx_div10 = 0;

	if (s == NULL || c == NULL || ts == NULL || !ts->PendingPong)
	{
		return;
	}

	hold64 = (now > ts->PendingPongRxTick) ? (now - ts->PendingPongRxTick) : 0;
	if (hold64 > 65535ULL) hold64 = 65535ULL;

	send_q_bytes = c->CurrentSendQueueSize + ts->SendFifo->size;
	if (c->SendBlocks2 != NULL)
	{
		prio_q_bytes = c->SendBlocks2->num_item * 128;
	}

	if (c->Tcp != NULL && c->Tcp->TcpSockList != NULL)
	{
		UINT i, n;
		LockList(c->Tcp->TcpSockList);
		n = LIST_NUM(c->Tcp->TcpSockList);
		active_tcp = (UCHAR)MIN(n, 255);
		for (i = 0; i < n; i++)
		{
			TCPSOCK *item = (TCPSOCK *)LIST_DATA(c->Tcp->TcpSockList, i);
			if (item != NULL && item->LateCount > max_late)
			{
				max_late = item->LateCount;
			}
		}
		UnlockList(c->Tcp->TcpSockList);
	}

	tmo_sec = (UCHAR)MIN(255, MAX(5, s->Timeout / 1000));
	if (s->RegAqmDropsTotal >= s->RegAqmDropsReported)
	{
		aqm_delta = s->RegAqmDropsTotal - s->RegAqmDropsReported;
	}
	s->RegAqmDropsReported = s->RegAqmDropsTotal;

	if (s->PrevCloseReportLeft > 0 && s->PrevCloseReason != REG_CLOSE_NONE)
	{
		prev_rc = s->PrevCloseReason;
		prev_rx_div10 = (USHORT)MIN(65535U, s->PrevCloseRxAgeMs / 10U);
		s->PrevCloseReportLeft--;
	}

	if (RegTelemIsCascadeHealthy(now))
	{
		sflags |= 0x01;
	}

	WRITE_UINT(pong + 0, ts->PendingPongSeq);
	WRITE_UINT64(pong + 4, ts->PendingPongClientTxMs);
	WRITE_USHORT(pong + 12, (USHORT)hold64);
	WRITE_UINT(pong + 14, send_q_bytes);
	WRITE_UINT(pong + 18, prio_q_bytes);
	WRITE_USHORT(pong + 22, (USHORT)MIN(65535U, max_late));
	pong[24] = active_tcp;
	pong[25] = tmo_sec;
	WRITE_USHORT(pong + 26, (USHORT)MIN(65535U, aqm_delta));
	pong[28] = prev_rc;
	pong[29] = sflags;
	WRITE_USHORT(pong + 30, prev_rx_div10);

	ts->PendingPong = false;
	RegWriteControlKeepAliveToFifo(s, ts, REG_KP_TYPE_PONG, pong, sizeof(pong));
}

void RegTelemFlushPendingOnSend(SESSION *s, CONNECTION *c, TCPSOCK *ts, bool piggyback_with_data, UINT64 now)
{
	if (!g_reg_initialized || s == NULL || c == NULL || ts == NULL || !ts->PendingPong)
	{
		return;
	}
	if (piggyback_with_data || now >= ts->PendingPongSendAfterTick)
	{
		RegBuildAndWritePong(s, c, ts, now);
	}
}

void RegTelemFlushCascadeRelay(SESSION *s, CONNECTION *c, TCPSOCK *ts, UINT64 now)
{
	UINT sent = 0;
	(void)c;

	if (!g_reg_initialized || ts == NULL || !RegIsCascadeServerSession(s))
	{
		return;
	}
	RegTelemNoteLinkServerActivity(now);

	while (sent < 3)
	{
		REG_RELAY_ITEM item;
		bool has_item = false;

		Lock(g_reg_lock);
		if (g_relay_count > 0)
		{
			item = g_relay_ring[g_relay_head];
			g_relay_head = (g_relay_head + 1) % REG_RELAY_QUEUE_CAP;
			g_relay_count--;
			has_item = true;
			if (item.FrameType == REG_KP_TYPE_RELAY_EVENT)
			{
				g_relayed_events_total++;
			}
			else if (item.FrameType == REG_KP_TYPE_RELAY_TELEM)
			{
				g_relayed_telem_total++;
			}
		}
		Unlock(g_reg_lock);

		if (!has_item)
		{
			break;
		}
		RegWriteControlKeepAliveToFifo(s, ts, item.FrameType, item.Payload, item.PayloadLen);
		sent++;
	}

	RegWriteRelayStatsMaybe(now);
}

UINT RegTelemGetNextWakeupMs(CONNECTION *c, UINT64 now)
{
	UINT min_wait = INFINITE;
	SESSION *s;

	if (!g_reg_initialized || c == NULL || c->Protocol != CONNECTION_TCP || c->Tcp == NULL || c->Tcp->TcpSockList == NULL)
	{
		return INFINITE;
	}
	s = c->Session;

	LockList(c->Tcp->TcpSockList);
	{
		UINT i, n = LIST_NUM(c->Tcp->TcpSockList);
		for (i = 0; i < n; i++)
		{
			TCPSOCK *ts = (TCPSOCK *)LIST_DATA(c->Tcp->TcpSockList, i);
			if (ts != NULL && ts->PendingPong)
			{
				if (now >= ts->PendingPongSendAfterTick)
				{
					min_wait = 1;
				}
				else
				{
					UINT diff = (UINT)(ts->PendingPongSendAfterTick - now);
					min_wait = MIN(min_wait, MAX(1U, diff));
				}
			}
		}
	}
	UnlockList(c->Tcp->TcpSockList);

	if (RegIsCascadeServerSession(s) && g_reg_lock != NULL)
	{
		UINT q_cnt = 0;
		Lock(g_reg_lock);
		q_cnt = g_relay_count;
		Unlock(g_reg_lock);
		if (q_cnt > 0)
		{
			min_wait = MIN(min_wait, 25U);
		}
	}

	return min_wait;
}
