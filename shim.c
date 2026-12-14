#define _GNU_SOURCE
#include <dlfcn.h>
#include <endian.h>
#include <errno.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define WOAL_ANDROID_PRIV_CMD	0x89fe
#define HOSTCMD_PREFIX		"MRVL_CMDhostcmd"
#define HOSTCMD_PREFIX_LEN	15
#define HOSTCMD_HDR_OFFSET	(HOSTCMD_PREFIX_LEN + sizeof(uint32_t)) /* 19 */
#define HOSTCMD_MIN_LEN		4

#define HOST_CMD_MFG_COMMAND	0x0089
#define MFG_CMD_GET_FW_VER	0x102a
#define MFG_CMD_RESP_BIT	0x8000
#define MFG_PROBE_CMD_LEN	36
#define MFG_PROBE_MIN_RESP_LEN	20

#define MFG_RESET_POLL_COUNT	50	/* 50 * 100 ms = 5 s */
#define MFG_RESET_POLL_US	100000
#define MFG_READY_POLL_COUNT	50	/* 50 * 200 ms = 10 s */
#define MFG_READY_POLL_US	200000

#define NXPWIFI_TM_ATTR_CMD		1
#define NXPWIFI_TM_ATTR_DATA		2
#define NXPWIFI_TM_CMD_HOSTCMD		0
#define NXPWIFI_TM_CMD_MFG_START	1
#define NXPWIFI_TM_CMD_MFG_STOP		2

#define SHIM_LOG_PREFIX		"labtool-nxpwifi-shim"

typedef int (*real_ioctl_t)(int fd, unsigned long request, ...);

struct android_wifi_priv_cmd {
	char *buf;
	int used_len;
	int total_len;
};

struct tm_reply_ctx {
	void *resp;
	size_t resp_cap;
	size_t *resp_len;
	int err;
};

static real_ioctl_t real_ioctl;
static bool shim_debug;

static pthread_mutex_t mfg_lock = PTHREAD_MUTEX_INITIALIZER;
static bool mfg_started;
static char mfg_ifname[IFNAMSIZ + 1];

#define shim_dbg(fmt, ...)						\
	do {								\
		if (shim_debug)						\
			fprintf(stderr, SHIM_LOG_PREFIX ": " fmt,	\
				##__VA_ARGS__);				\
	} while (0)

#define shim_err(fmt, ...)						\
	fprintf(stderr, SHIM_LOG_PREFIX ": " fmt, ##__VA_ARGS__)

static void __attribute__((constructor)) shim_init(void)
{
	real_ioctl = (real_ioctl_t)dlsym(RTLD_NEXT, "ioctl");
	shim_debug = getenv("NXPWIFI_SHIM_DEBUG") != NULL;
}

static int err_cb(struct sockaddr_nl *nla, struct nlmsgerr *err, void *arg)
{
	struct tm_reply_ctx *ctx = arg;
	(void)nla;

	ctx->err = err->error;
	return NL_STOP;
}

static int finish_cb(struct nl_msg *msg, void *arg)
{
	struct tm_reply_ctx *ctx = arg;
	(void)msg;

	if (ctx->err > 0)
		ctx->err = 0;
	return NL_STOP;
}

static int valid_cb(struct nl_msg *msg, void *arg)
{
	struct tm_reply_ctx *ctx = arg;
	struct nlattr *tb[NL80211_ATTR_MAX + 1];
	struct nlattr *tm_tb[NXPWIFI_TM_ATTR_DATA + 1];

	if (genlmsg_parse(nlmsg_hdr(msg), 0, tb, NL80211_ATTR_MAX, NULL) < 0)
		return NL_SKIP;

	if (!tb[NL80211_ATTR_TESTDATA])
		return NL_SKIP;

	if (nla_parse_nested(tm_tb, NXPWIFI_TM_ATTR_DATA,
			     tb[NL80211_ATTR_TESTDATA], NULL) < 0)
		return NL_SKIP;

	if (tm_tb[NXPWIFI_TM_ATTR_DATA] && ctx->resp && ctx->resp_len) {
		size_t data_len = nla_len(tm_tb[NXPWIFI_TM_ATTR_DATA]);
		void *data = nla_data(tm_tb[NXPWIFI_TM_ATTR_DATA]);

		if (data_len > ctx->resp_cap) {
			shim_err("reply truncated: %zu > %zu\n",
				 data_len, ctx->resp_cap);
			ctx->err = -EMSGSIZE;
			return NL_STOP;
		}
		memcpy(ctx->resp, data, data_len);
		*ctx->resp_len = data_len;
	}

	return NL_SKIP;
}

static int send_nl80211_testmode(const char *ifname, uint32_t tm_cmd,
				 const void *cmd, size_t cmd_len, void *resp,
				 size_t resp_cap, size_t *resp_len)
{
	struct nl_sock *sock = NULL;
	struct nl_msg *msg = NULL;
	struct nl_cb *cb = NULL;
	struct tm_reply_ctx ctx;
	struct nlattr *nest;
	unsigned int ifindex;
	int nl80211_id;
	int ret = -EFAULT;

	if (resp_len)
		*resp_len = 0;

	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		ret = errno ? -errno : -ENODEV;
		shim_err("if_nametoindex(%s) failed: %s\n",
			 ifname, strerror(-ret));
		goto out;
	}

	sock = nl_socket_alloc();
	if (!sock) {
		ret = -ENOMEM;
		shim_err("nl_socket_alloc failed\n");
		goto out;
	}

	if (genl_connect(sock) < 0) {
		shim_err("genl_connect failed\n");
		goto out;
	}

	nl80211_id = genl_ctrl_resolve(sock, "nl80211");
	if (nl80211_id < 0) {
		shim_err("genl_ctrl_resolve(nl80211) failed\n");
		goto out;
	}

	msg = nlmsg_alloc();
	if (!msg) {
		ret = -ENOMEM;
		shim_err("nlmsg_alloc failed\n");
		goto out;
	}

	if (!genlmsg_put(msg, 0, 0, nl80211_id, 0, 0,
			 NL80211_CMD_TESTMODE, 0)) {
		ret = -ENOMEM;
		goto out;
	}

	if (nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex) < 0) {
		ret = -EMSGSIZE;
		goto out;
	}

	nest = nla_nest_start(msg, NL80211_ATTR_TESTDATA);
	if (!nest) {
		ret = -EMSGSIZE;
		goto out;
	}

	if (nla_put_u32(msg, NXPWIFI_TM_ATTR_CMD, tm_cmd) < 0) {
		ret = -EMSGSIZE;
		goto out;
	}
	if (cmd && cmd_len > 0 &&
	    nla_put(msg, NXPWIFI_TM_ATTR_DATA, cmd_len, cmd) < 0) {
		ret = -EMSGSIZE;
		goto out;
	}

	nla_nest_end(msg, nest);

	ctx.resp = resp;
	ctx.resp_cap = resp_cap;
	ctx.resp_len = resp_len;
	ctx.err = 1;

	cb = nl_cb_alloc(NL_CB_DEFAULT);
	if (!cb) {
		ret = -ENOMEM;
		goto out;
	}

	nl_cb_err(cb, NL_CB_CUSTOM, err_cb, &ctx);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_cb, &ctx);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, finish_cb, &ctx);
	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, valid_cb, &ctx);

	if (nl_send_auto(sock, msg) < 0) {
		shim_err("nl_send_auto failed\n");
		goto out;
	}

	while (ctx.err > 0) {
		int nl_ret = nl_recvmsgs(sock, cb);

		if (nl_ret < 0 && ctx.err > 0) {
			shim_err("nl_recvmsgs failed: %d\n", nl_ret);
			ctx.err = -EIO;
			break;
		}
	}

	ret = ctx.err;
out:
	if (cb)
		nl_cb_put(cb);
	if (msg)
		nlmsg_free(msg);
	if (sock)
		nl_socket_free(sock);
	return ret;
}

static bool probe_mfg_ready(const char *ifname)
{
	uint8_t buf[MFG_PROBE_CMD_LEN] = { 0 };
	uint16_t cmd_code = htole16(HOST_CMD_MFG_COMMAND);
	uint16_t cmd_size = htole16(sizeof(buf));
	uint32_t mfg_cmd = htole32(MFG_CMD_GET_FW_VER);
	uint32_t mfg_err;
	size_t resp_len = 0;

	memcpy(buf, &cmd_code, sizeof(cmd_code));
	memcpy(buf + 2, &cmd_size, sizeof(cmd_size));
	memcpy(buf + 8, &mfg_cmd, sizeof(mfg_cmd));

	if (send_nl80211_testmode(ifname, NXPWIFI_TM_CMD_HOSTCMD,
				  buf, sizeof(buf), buf, sizeof(buf),
				  &resp_len) < 0 ||
	    resp_len < MFG_PROBE_MIN_RESP_LEN)
		return false;

	memcpy(&mfg_cmd, buf + 8, sizeof(mfg_cmd));
	memcpy(&mfg_err, buf + 16, sizeof(mfg_err));
	return le32toh(mfg_cmd) == (MFG_CMD_GET_FW_VER | MFG_CMD_RESP_BIT) &&
	       le32toh(mfg_err) == 0;
}

static int ensure_mfg_mode(const char *ifname)
{
	unsigned int old_idx;
	bool reset_done = false;
	bool ready = false;
	int ret = 0;

	pthread_mutex_lock(&mfg_lock);
	if (mfg_started)
		goto out;

	old_idx = if_nametoindex(ifname);
	if (!old_idx) {
		ret = errno ? -errno : -ENODEV;
		goto out;
	}

	if (probe_mfg_ready(ifname)) {
		shim_dbg("if=%s already in mfg mode\n", ifname);
		snprintf(mfg_ifname, sizeof(mfg_ifname), "%s", ifname);
		mfg_started = true;
		goto out;
	}

	shim_dbg("if=%s entering mfg mode\n", ifname);
	ret = send_nl80211_testmode(ifname, NXPWIFI_TM_CMD_MFG_START,
				    NULL, 0, NULL, 0, NULL);
	if (ret < 0)
		goto out;

	snprintf(mfg_ifname, sizeof(mfg_ifname), "%s", ifname);
	mfg_started = true;

	/* Wait for async card_reset to recreate the netdev */
	for (int i = 0; i < MFG_RESET_POLL_COUNT; i++) {
		unsigned int idx = if_nametoindex(ifname);

		if (idx && idx != old_idx) {
			reset_done = true;
			break;
		}
		usleep(MFG_RESET_POLL_US);
	}

	if (!reset_done) {
		shim_err("timed out waiting for %s to reappear after reset\n",
			 ifname);
		ret = -ETIMEDOUT;
		goto out;
	}

	/* Wait for MFG firmware internal init to finish */
	for (int i = 0; i < MFG_READY_POLL_COUNT; i++) {
		if (probe_mfg_ready(ifname)) {
			ready = true;
			break;
		}
		usleep(MFG_READY_POLL_US);
	}

	if (!ready) {
		shim_err("timed out waiting for mfg firmware on %s\n", ifname);
		ret = -ETIMEDOUT;
	}

out:
	pthread_mutex_unlock(&mfg_lock);
	return ret;
}

static void __attribute__((destructor)) shim_finished(void)
{
	if (!mfg_started)
		return;

	shim_dbg("if=%s leaving mfg mode\n", mfg_ifname);
	send_nl80211_testmode(mfg_ifname, NXPWIFI_TM_CMD_MFG_STOP,
			      NULL, 0, NULL, 0, NULL);
}

int ioctl(int fd, unsigned long request, ...)
{
	struct android_wifi_priv_cmd *priv_cmd;
	char ifname[IFNAMSIZ + 1];
	size_t resp_len = 0;
	uint32_t resp_len32;
	struct ifreq *ifr;
	uint16_t cmd_code;
	uint16_t cmd_size;
	size_t payload_cap;
	va_list args;
	void *arg;
	int ret;

	va_start(args, request);
	arg = va_arg(args, void *);
	va_end(args);

	if (!real_ioctl) {
		real_ioctl = (real_ioctl_t)dlsym(RTLD_NEXT, "ioctl");
		if (!real_ioctl) {
			shim_err("dlsym(ioctl) failed: %s\n", dlerror());
			errno = ENOSYS;
			return -1;
		}
	}

	if (request != WOAL_ANDROID_PRIV_CMD || !arg)
		goto passthrough;

	ifr = (struct ifreq *)arg;
	priv_cmd = (struct android_wifi_priv_cmd *)ifr->ifr_data;

	if (!priv_cmd || !priv_cmd->buf ||
	    priv_cmd->total_len < (int)(HOSTCMD_HDR_OFFSET + HOSTCMD_MIN_LEN))
		goto passthrough;

	if (memcmp(priv_cmd->buf, HOSTCMD_PREFIX, HOSTCMD_PREFIX_LEN) != 0)
		goto passthrough;

	snprintf(ifname, sizeof(ifname), "%.*s", IFNAMSIZ, ifr->ifr_name);
	payload_cap = (size_t)priv_cmd->total_len - HOSTCMD_HDR_OFFSET;
	memcpy(&cmd_code, priv_cmd->buf + HOSTCMD_HDR_OFFSET, sizeof(cmd_code));
	memcpy(&cmd_size, priv_cmd->buf + HOSTCMD_HDR_OFFSET + 2,
	       sizeof(cmd_size));
	cmd_code = le16toh(cmd_code);
	cmd_size = le16toh(cmd_size);

	if (cmd_size < HOSTCMD_MIN_LEN || cmd_size > payload_cap) {
		shim_err("invalid cmd_size=%u (cap=%zu)\n",
			 cmd_size, payload_cap);
		errno = EINVAL;
		return -1;
	}

	shim_dbg("if=%s cmd=0x%04x size=%u total_len=%d\n",
		 ifname, cmd_code, cmd_size, priv_cmd->total_len);

	ret = ensure_mfg_mode(ifname);
	if (ret < 0) {
		shim_err("switching to mfg mode failed: %s (%d)\n",
			 strerror(-ret), ret);
		errno = -ret;
		return -1;
	}

	ret = send_nl80211_testmode(ifname,
				    NXPWIFI_TM_CMD_HOSTCMD,
				    priv_cmd->buf + HOSTCMD_HDR_OFFSET,
				    cmd_size,
				    priv_cmd->buf + HOSTCMD_HDR_OFFSET,
				    payload_cap, &resp_len);
	if (ret < 0) {
		shim_err("testmode failed for cmd=0x%04x: %s (%d)\n",
			 cmd_code, strerror(-ret), ret);
		errno = -ret;
		return -1;
	}

	shim_dbg("if=%s cmd=0x%04x resp_len=%zu\n",
		 ifname, cmd_code, resp_len);

	resp_len32 = (uint32_t)resp_len;
	memcpy(priv_cmd->buf + HOSTCMD_PREFIX_LEN, &resp_len32,
	       sizeof(resp_len32));
	priv_cmd->used_len = (int)(HOSTCMD_HDR_OFFSET + resp_len);
	return 0;

passthrough:
	return real_ioctl(fd, request, arg);
}
