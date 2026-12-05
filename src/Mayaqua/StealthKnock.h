// SoftEther VPN Source Code - Private Knock-HMAC Handshake & Nginx HTTP Camouflage
// Apache License, Version 2.0

#ifndef	STEALTH_KNOCK_H
#define	STEALTH_KNOCK_H

#define	STEALTH_KNOCK_KEY_PATH			"/var/lib/systemd/softether-knock.key"
#define	STEALTH_KNOCK_MODE_PATH			"/var/lib/systemd/softether-knock.mode"

#define	STEALTH_HTTP_INIT_PATH			"/api/v1/session/init"
#define	STEALTH_HTTP_SYNC_PATH			"/api/v1/session/sync"

#define	STEALTH_KNOCK_DOMAIN_TAG		"knock-v1"
#define	STEALTH_KNOCK_KEY_SIZE			32
#define	STEALTH_KNOCK_TS_SIZE			8
#define	STEALTH_KNOCK_NONCE_SIZE		16
#define	STEALTH_KNOCK_MAC_SIZE			32
#define	STEALTH_KNOCK_MIN_PAD			64
#define	STEALTH_KNOCK_MAX_PAD			1024
#define	STEALTH_KNOCK_MIN_BODY			(STEALTH_KNOCK_TS_SIZE + STEALTH_KNOCK_NONCE_SIZE + STEALTH_KNOCK_MIN_PAD + STEALTH_KNOCK_MAC_SIZE)
#define	STEALTH_KNOCK_MAX_BODY			(STEALTH_KNOCK_TS_SIZE + STEALTH_KNOCK_NONCE_SIZE + STEALTH_KNOCK_MAX_PAD + STEALTH_KNOCK_MAC_SIZE)
#define	STEALTH_KNOCK_MAX_DRAIN_BYTES	8192
#define	STEALTH_KNOCK_SKEW_SEC			120ULL

#define	STEALTH_DEFAULT_USER_AGENT		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)"

void StealthKnockInit(void);
void StealthKnockFree(void);

bool StealthKnockHasKey(void);
bool StealthKnockIsStrict(void);

void StealthFormatHostHeader(SOCK *s, char *dst, UINT dst_size);
UCHAR *StealthKnockBuildInitBody(const char *method, const char *path, const char *host, UINT *out_size);
bool StealthKnockVerifyInitBody(const char *method, const char *path, const char *host, const UCHAR *body, UINT body_size);

bool HttpSendNginxRoot(SOCK *s, bool head_only);
bool HttpSendNginxNotFound(SOCK *s, bool head_only);

#endif	// STEALTH_KNOCK_H
