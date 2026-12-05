// SoftEther VPN Source Code - Regulator & In-Band Stealth Telemetry Module
// Apache License, Version 2.0

#ifndef	REGULATOR_TELEMETRY_H
#define	REGULATOR_TELEMETRY_H

// Wire magic inside KEEP_ALIVE_MAGIC (0xffffffff) payload
#define	REG_KP_MAGIC					0xE7D45CA1U
#define	REG_KP_VERSION					1

// Frame types inside KEEP_ALIVE_MAGIC
#define	REG_KP_TYPE_PING				1
#define	REG_KP_TYPE_PONG				2
#define	REG_KP_TYPE_TELEM				3
#define	REG_KP_TYPE_RELAY_TELEM			4
#define	REG_KP_TYPE_RELAY_EVENT			5

// Stealth frame sizing bounds (must never exceed MAX_KEEPALIVE_SIZE = 512)
#define	REG_KP_HEADER_SIZE				12
#define	REG_KP_MIN_FRAME_SIZE			64
#define	REG_KP_MAX_FRAME_SIZE			512
#define	REG_KP_MAX_PAYLOAD_SIZE			480

// Disconnect / close reason codes (shared between server events.jsonl, PONG, and client)
#define	REG_CLOSE_NONE					0
#define	REG_CLOSE_PEER_FIN				1
#define	REG_CLOSE_PEER_RST				2
#define	REG_CLOSE_IDLE_TIMEOUT			3
#define	REG_CLOSE_FRAME_DESYNC			4
#define	REG_CLOSE_TOO_MANY_CONN			5
#define	REG_CLOSE_SSL_ERROR				6
#define	REG_CLOSE_SEND_ERROR			7
#define	REG_CLOSE_SERVER_HALT			8
#define	REG_CLOSE_CASCADE_DROP			9

// Per-session AQM parameters for normal client sessions
#define	REG_AQM_BULK_QUEUE_SOFT_BYTES	(96 * 1024)
#define	REG_AQM_FIFO_BULK_CAP_BYTES		(128 * 1024)
#define	REG_AQM_PRIO_HEADROOM_BYTES		(64 * 1024)
#define	REG_AQM_MAX_SOJOURN_MS			180

// Adaptive session timeout bounds (ms) for normal client roaming resilience
#define	REG_SESSION_TIMEOUT_BASE_MS		35000
#define	REG_SESSION_TIMEOUT_ROAM_MS		60000
#define	REG_ROAM_HOLD_DURATION_MS		120000

// Lifecycle
void RegTelemInit(void);
void RegTelemFree(void);
void RegTelemMarkExitNode(void);
bool RegTelemIsExitNode(void);
void RegTelemNoteLinkServerActivity(UINT64 now);
bool RegTelemIsCascadeHealthy(UINT64 now);

// Authenticated IP amnesty against false NoSsl / DosList lockouts behind shared NAT
void RegTelemRegisterAuthedIp(IP *ip);
bool RegTelemIsAuthedIp(IP *ip);

// Session & socket hooks
void RegTelemInitSession(SESSION *s);
void RegTelemCleanupSession(SESSION *s);
void RegTelemOnTcpSockEstablished(SESSION *s, TCPSOCK *ts, bool is_additional);
void RegTelemOnTcpSockClosing(SESSION *s, TCPSOCK *ts, UCHAR explicit_reason);
void RegTelemOnSessionEnding(SESSION *s, UCHAR reason);
void RegTelemMaybeEmitSlotStat(SESSION *s, UINT64 now);

// Per-session AQM & adaptive timeout
void RegTelemApplySessionAqm(SESSION *s, CONNECTION *c, UINT64 now);
void RegTelemUpdateAdaptiveTimeout(SESSION *s, UINT64 now);

// In-band KEEP_ALIVE_MAGIC handling & stealth PONG / cascade relay
bool RegTelemHandleKeepAlivePayload(SESSION *s, CONNECTION *c, TCPSOCK *ts, UCHAR *payload, UINT payload_size, UINT64 now);
void RegTelemFlushPendingOnSend(SESSION *s, CONNECTION *c, TCPSOCK *ts, bool piggyback_with_data, UINT64 now);
void RegTelemFlushCascadeRelay(SESSION *s, CONNECTION *c, TCPSOCK *ts, UINT64 now);
UINT RegTelemGetNextWakeupMs(CONNECTION *c, UINT64 now);

const char *RegTelemCloseReasonName(UCHAR code);

#endif	// REGULATOR_TELEMETRY_H
