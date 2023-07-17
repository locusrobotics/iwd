#include <ell/ell.h>

#include <signal.h>
#include <stdio.h>
#include <linux/if_ether.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <errno.h>
#include <arpa/inet.h>
#include <getopt.h>
#include <unistd.h>
#include <asm/byteorder.h>
#include <netdb.h>

#include "linux/nl80211.h"

static bool debug;
static struct l_genl *genl;
static struct l_genl_family *hwsim;
static struct l_genl_family *nl80211;
static int exit_status;
static struct l_queue *write_queue;
static struct l_io *io;
static uint16_t hwsim_id;
static struct l_queue *local_radios;
static const char *server;
static unsigned long int port;

struct radio_info {
	uint8_t addr[6];
	char *hostname;
};

/* Std 802.11, Section 8.2.3 */
#define IEEE80211_MAX_DATA_LEN		2304

#define MAC "%02x:%02x:%02x:%02x:%02x:%02x"
#define MAC_STR(a) (a)[0], (a)[1], (a)[2], (a)[3], (a)[4], (a)[5]

/* 802.11, Section 8.2.4.1.1, Figure 8-2 */
struct mpdu_fc {
#if defined(__LITTLE_ENDIAN_BITFIELD)
	uint8_t protocol_version:2;
	uint8_t type:2;
	uint8_t subtype:4;
	bool to_ds:1;
	bool from_ds:1;
	bool more_fragments:1;
	bool retry:1;
	bool power_mgmt:1;
	bool more_data:1;
	bool protected_frame:1;
	bool order:1;
#elif defined (__BIG_ENDIAN_BITFIELD)
	uint8_t subtype:4;
	uint8_t type:2;
	uint8_t protocol_version:2;
	bool order:1;
	bool protected_frame:1;
	bool more_data:1;
	bool power_mgmt:1;
	bool retry:1;
	bool more_fragments:1;
	bool from_ds:1;
	bool to_ds:1;
#else
#error  "Please fix <asm/byteorder.h>"
#endif
} __attribute__ ((packed));

/* 802.11, Section 8.3.3.1 */
struct mmpdu_header {
	struct mpdu_fc fc;
	__le16 duration;
	unsigned char address_1[6];
	unsigned char address_2[6];
	unsigned char address_3[6];
#if defined(__LITTLE_ENDIAN_BITFIELD)
	uint8_t fragment_number:4;
	uint8_t sequence_number_low:4;
#elif defined (__BIG_ENDIAN_BITFIELD)
	uint8_t sequence_number_low:4;
	uint8_t fragment_number:4;
#else
#error  "Please fix <asm/byteorder.h>"
#endif
	uint8_t sequence_number_high;
	__le32 ht_control; /* ToDo? */
} __attribute__ ((packed));

/* 802.11, Section 8.3.3.11 */
struct mmpdu_authentication {
	__le16 algorithm;
	__le16 transaction_sequence;
	__le16 status;
	uint8_t ies[];
} __attribute__ ((packed));

static size_t mmpdu_header_len(const struct mmpdu_header *mmpdu)
{
	return mmpdu->fc.order == 0 ? 24 : 28;
}

static const void *mmpdu_body(const struct mmpdu_header *mmpdu)
{
	return ((const uint8_t *) mmpdu + mmpdu_header_len(mmpdu));
}

static bool util_address_is_broadcast(const uint8_t *addr)
{
	static uint8_t mcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

	if (!memcmp(addr, mcast, 6))
		return true;

	return false;
}

static bool util_string_to_address(const char *str, uint8_t *out_addr)
{
	unsigned int i;
	uint8_t addr[6];

	if (!str)
		return false;

	if (strlen(str) != 17)
		return false;

	for (i = 0; i < 15; i += 3) {
		if (!l_ascii_isxdigit(str[i]))
			return false;

		if (!l_ascii_isxdigit(str[i + 1]))
			return false;

		if (str[i + 2] != ':')
			return false;
	}

	if (!l_ascii_isxdigit(str[i]))
		return false;

	if (!l_ascii_isxdigit(str[i + 1]))
		return false;

	if (sscanf(str, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx",
			&addr[0], &addr[1], &addr[2],
			&addr[3], &addr[4], &addr[5]) != 6)
		return false;

	memcpy(out_addr, addr, sizeof(addr));

	return true;
}

struct hwsim_tx_info {
	int8_t idx;
	uint8_t count;
};

struct hwsim_frame {
	int refcount;
	uint8_t src_ether_addr[ETH_ALEN];
	uint8_t dst_ether_addr[ETH_ALEN];
	uint32_t flags;
	const uint64_t *cookie;
	int32_t signal;
	uint32_t frequency;
	uint16_t tx_info_len;
	const struct hwsim_tx_info *tx_info;
	uint16_t payload_len;
	const uint8_t *payload;
};

struct io_message {
	struct l_genl_msg *msg;
	const void *data;
	size_t size;
};

enum {
	HWSIM_CMD_UNSPEC,
	HWSIM_CMD_REGISTER,
	HWSIM_CMD_FRAME,
	HWSIM_CMD_TX_INFO_FRAME,
	HWSIM_CMD_NEW_RADIO,
	HWSIM_CMD_DEL_RADIO,
	HWSIM_CMD_GET_RADIO,
	__HWSIM_CMD_MAX,
};
#define HWSIM_CMD_MAX (__HWSIM_CMD_MAX - 1)

enum {
	HWSIM_ATTR_UNSPEC,
	HWSIM_ATTR_ADDR_RECEIVER,
	HWSIM_ATTR_ADDR_TRANSMITTER,
	HWSIM_ATTR_FRAME,
	HWSIM_ATTR_FLAGS,
	HWSIM_ATTR_RX_RATE,
	HWSIM_ATTR_SIGNAL,
	HWSIM_ATTR_TX_INFO,
	HWSIM_ATTR_COOKIE,
	HWSIM_ATTR_CHANNELS,
	HWSIM_ATTR_RADIO_ID,
	HWSIM_ATTR_REG_HINT_ALPHA2,
	HWSIM_ATTR_REG_CUSTOM_REG,
	HWSIM_ATTR_REG_STRICT_REG,
	HWSIM_ATTR_SUPPORT_P2P_DEVICE,
	HWSIM_ATTR_USE_CHANCTX,
	HWSIM_ATTR_DESTROY_RADIO_ON_CLOSE,
	HWSIM_ATTR_RADIO_NAME,
	HWSIM_ATTR_NO_VIF,
	HWSIM_ATTR_FREQ,
	HWSIM_ATTR_PAD,
	HWSIM_ATTR_TX_INFO_FLAGS,
	HWSIM_ATTR_PERM_ADDR,
	HWSIM_ATTR_IFTYPE_SUPPORT,
	HWSIM_ATTR_CIPHER_SUPPORT,
	__HWSIM_ATTR_MAX,
};
#define HWSIM_ATTR_MAX (__HWSIM_ATTR_MAX - 1)

enum hwsim_tx_control_flags {
	HWSIM_TX_CTL_REQ_TX_STATUS		= 1 << 0,
	HWSIM_TX_CTL_NO_ACK			= 1 << 1,
	HWSIM_TX_STAT_ACK			= 1 << 2,
};

#define IEEE80211_TX_RATE_TABLE_SIZE	4

static void io_message_free(void *data)
{
	struct io_message *msg = data;

	l_genl_msg_unref(msg->msg);
	l_free(msg);
}

static bool io_write(struct l_io *io, void *user_data)
{
	struct io_message *msg;
	ssize_t bytes_written;

	msg = l_queue_pop_head(write_queue);
	if (!msg)
		return true;

	bytes_written = send(l_io_get_fd(io), msg->data, msg->size, 0);
	io_message_free(msg);

	if (bytes_written < 0) {
		l_error("socket write error: %s (%i)", strerror(errno), errno);
		return false;
	}

	return true;
}

static void print_frame(const struct mmpdu_header *mpdu, bool tx)
{
	const struct mmpdu_authentication *auth;

	const char *prefix = (tx) ? "[TX]" : "[RX]";

	switch (mpdu->fc.type) {
	case 0:
		switch (mpdu->fc.subtype) {
		case 0:
			l_info("%s Association request from "MAC,
				prefix, MAC_STR(mpdu->address_2));
			break;
		case 1:
			l_info("%s Association response from "MAC,
				prefix, MAC_STR(mpdu->address_2));
			break;
		case 11:
			auth = mmpdu_body(mpdu);
			l_info("%s Authentication %s from "MAC,
				prefix, auth->transaction_sequence == 1 ?
				"request" : "reply", MAC_STR(mpdu->address_2));
			break;
		case 8:
			/* Beacons are very spammy, don't print them */
			break;
		default:
			l_info("%s Management frame subtype %u", prefix,
				mpdu->fc.subtype);
			break;
		}
		break;
	case 1:
		switch (mpdu->fc.subtype) {
		case 13:
			l_info("%s Ack from "MAC, prefix,
				MAC_STR(mpdu->address_1));
			break;
		default:
			l_info("%s Control frame %u", prefix,
				mpdu->fc.subtype);
			break;
		}
		break;
	}
}

static bool send_frame(struct hwsim_frame *frame)
{
	struct l_genl_msg *msg;
	uint32_t rx_rate = 2;
	struct io_message *io_msg;

	if (!io)
		return true;

	msg = l_genl_msg_new_sized(HWSIM_CMD_FRAME,
					128 + frame->payload_len);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_ADDR_RECEIVER, ETH_ALEN,
				frame->dst_ether_addr);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_ADDR_TRANSMITTER, ETH_ALEN,
				frame->src_ether_addr);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_FRAME, frame->payload_len,
				frame->payload);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_RX_RATE, 4,
				&rx_rate);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_SIGNAL, 4,
				&frame->signal);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_FREQ, 4,
				&frame->frequency);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_COOKIE, 8, frame->cookie);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_TX_INFO, frame->tx_info_len,
				frame->tx_info);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_FLAGS, 4, &frame->flags);

	io_msg = l_new(struct io_message, 1);
	io_msg->msg = msg;
	io_msg->data = l_genl_msg_to_data(msg, hwsim_id, NLM_F_ACK, 0, 0,
						&io_msg->size);

	if (!write_queue)
		write_queue = l_queue_new();

	l_queue_push_tail(write_queue, io_msg);

	if (!l_io_set_write_handler(io, io_write, NULL, NULL))
		l_info("set write handler failed");

	return true;
}

static void send_frame_cb(struct l_genl_msg *msg, void *user_data)
{
	int err = l_genl_msg_get_error(msg);

	if (err < 0) {
		l_error("Failed to send command %s (%d)",
			l_genl_msg_get_command(msg) == HWSIM_CMD_FRAME ?
			"CMD_FRAME" : "CMD_TX_INFO", err);
	}
}

static bool match_bssid(const void *a, const void *b)
{
	const uint8_t *addr1 = a;
	const uint8_t *addr2 = b;

	if (!memcmp(addr1, addr2, 6))
		return true;

	return false;
}

static void handle_tx_info(struct l_genl_msg *msg)
{
	if (!l_genl_family_send(hwsim, msg, NULL, NULL, NULL)) {
		l_error("Sending HWSIM_CMD_TX_INFO_FRAME failed");
		return;
	}
}

static void send_io_tx_info(struct l_genl_msg *msg)
{
	struct l_genl_attr attr;
	uint16_t type, len;
	const void *data;
	const struct mmpdu_header *mpdu = NULL;
	uint32_t flags = 0;
	int32_t signal = 0;
	uint64_t cookie = 0;
	const uint8_t *tx_info = NULL;
	size_t tx_info_len = 0;
	struct io_message *io_msg;

	if (!l_genl_attr_init(&attr, msg)) {
		l_error("failed to parse genl message");
		return;
	}

	while (l_genl_attr_next(&attr, &type, &len, &data)) {
		switch (type) {
		case HWSIM_ATTR_FRAME:
			mpdu = (const struct mmpdu_header *)data;
			break;
		case HWSIM_ATTR_FLAGS:
			flags = l_get_u32(data);
			flags |= HWSIM_TX_STAT_ACK;
			break;
		case HWSIM_ATTR_SIGNAL:
			signal |= l_get_s32(data);
			break;
		case HWSIM_ATTR_COOKIE:
			cookie = l_get_u64(data);
			break;
		case HWSIM_ATTR_TX_INFO:
			tx_info = data;
			tx_info_len = len;
			break;
		}
	}

	if (!flags || !signal || !cookie || !tx_info || !mpdu)
		return;

	msg = l_genl_msg_new_sized(HWSIM_CMD_TX_INFO_FRAME,
					128 + tx_info_len);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_ADDR_TRANSMITTER, ETH_ALEN,
				mpdu->address_2);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_ADDR_RECEIVER, ETH_ALEN,
				mpdu->address_1);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_FLAGS, 4, &flags);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_SIGNAL, 4, &signal);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_COOKIE, 8, &cookie);
	l_genl_msg_append_attr(msg, HWSIM_ATTR_TX_INFO, tx_info_len, tx_info);

	io_msg = l_new(struct io_message, 1);
	io_msg->msg = msg;
	io_msg->data = l_genl_msg_to_data(msg, hwsim_id, NLM_F_ACK, 0, 0,
						&io_msg->size);

	if (!write_queue)
		write_queue = l_queue_new();

	l_queue_push_tail(write_queue, io_msg);

	if (!l_io_set_write_handler(io, io_write, NULL, NULL))
		l_info("set write handler failed");
}

/*
 * Frame data from external source. This should be in netlink format but needs
 * modification since this kernel has no idea about any radios other than
 * its own.
 */
static bool io_read(struct l_io *io, void *user_data)
{
	struct l_genl_msg *msg;
	struct l_genl_msg *new;
	uint8_t buf[8192];
	ssize_t l = 0;
	struct l_genl_attr attr;
	uint16_t type, len;
	const void *data;
	const struct mmpdu_header *mpdu = NULL;
	uint8_t cmd;

	const struct l_queue_entry *e;

	l = read(l_io_get_fd(io), buf, sizeof(buf));
	if (l <= 0) {
		l_error("socket read error: %s (%i)", strerror(errno), errno);
		return false;
	}

	msg = l_genl_msg_new_from_data(buf, (size_t)l);
	if (!msg) {
		l_error("l_genl_msg_new_from_data() failed");
		return false;
	}

	cmd = l_genl_msg_get_command(msg);

	if (cmd == HWSIM_CMD_TX_INFO_FRAME) {
		handle_tx_info(msg);
		return true;
	}

	/*
	 * TODO: HWSIM_CMD_TX_INFO?
	 */
	if (cmd != HWSIM_CMD_FRAME)
		return true;

	if (!l_genl_attr_init(&attr, msg)) {
		l_error("failed to parse genl message");
		return true;
	}

	new = l_genl_msg_new_sized(cmd, l);

	while (l_genl_attr_next(&attr, &type, &len, &data)) {
		switch (type) {
		/*
		 * Don't append transmitter/receiver as they are addresses
		 * associated with a remote peer, not the adapter here.
		 */
		case HWSIM_ATTR_ADDR_TRANSMITTER:
		case HWSIM_ATTR_ADDR_RECEIVER:
			break;
		case HWSIM_ATTR_FRAME:
			mpdu = (const struct mmpdu_header *)data;
			/* fall through */
		default:
			/* Append any other data as-is */
			l_genl_msg_append_attr(new, type, len, data);
		}
	}

	/* Send back TX info to ack the frame */
	send_io_tx_info(msg);

	if (debug)
		print_frame(mpdu, false);

	for (e = l_queue_get_entries(local_radios); e; e = e->next) {
		struct radio_info *info = e->data;

		/*
		 * Check the destination, if not a broadcast and not a local
		 * radio skip it.
		 */
		if (!util_address_is_broadcast(mpdu->address_1) &&
				memcmp(info->addr, mpdu->address_1, 6) != 0)
			continue;

		/* Use this radio's address as the receiver */
		l_genl_msg_append_attr(new, HWSIM_ATTR_ADDR_RECEIVER, 6,
					info->addr);

		if (!l_genl_family_send(hwsim, l_genl_msg_ref(new), NULL,
					send_frame_cb, NULL)) {
			l_error("failed to send remote message to kernel");
			continue;
		}
	}

	l_genl_msg_unref(msg);

	return true;
}

static void unicast_handler(struct l_genl_msg *msg, void *user_data)
{
	struct hwsim_frame *frame;
	const struct mmpdu_header *mpdu;
	struct l_genl_attr attr;
	uint16_t type, len;
	const void *data;
	const uint8_t *transmitter = NULL;

	if (l_genl_msg_get_command(msg) != HWSIM_CMD_FRAME)
		return;

	if (!l_genl_attr_init(&attr, msg))
		return;

	frame = l_new(struct hwsim_frame, 1);

	while (l_genl_attr_next(&attr, &type, &len, &data)) {
		switch (type) {
		case HWSIM_ATTR_ADDR_TRANSMITTER:
			if (len != ETH_ALEN)
				break;

			transmitter = data;
			break;

		case HWSIM_ATTR_FREQ:
			if (len != 4)
				break;

			frame->frequency = l_get_u32(data);
			break;

		case HWSIM_ATTR_FLAGS:
			if (len != 4)
				break;

			frame->flags = l_get_u32(data);
			break;

		case HWSIM_ATTR_COOKIE:
			if (len != 8)
				break;

			frame->cookie = (const uint64_t *) data;

			break;

		case HWSIM_ATTR_FRAME:
			if (len > IEEE80211_MAX_DATA_LEN)
				break;

			/* Duration + Address1 + Address2 + Address3 + SeqCtl */
			if (len < sizeof(struct mpdu_fc) + 22) {
				l_error("Frame payload too short for header");
				break;
			}

			frame->payload_len = len;
			frame->payload = data;

			break;
		case HWSIM_ATTR_SIGNAL:
			if (len != 4)
				break;

			frame->signal = l_get_u32(data);

			break;
		case HWSIM_ATTR_TX_INFO:
			if (len > sizeof(struct hwsim_tx_info) *
					IEEE80211_TX_RATE_TABLE_SIZE)
				break;

			frame->tx_info_len = len;
			frame->tx_info = data;

			break;

		default:
			if (type >= __HWSIM_ATTR_MAX)
				l_warn("Unknown attribute type: %u", type);
			break;
		}
	}

	if (!frame->payload || !frame->tx_info || !frame->cookie ||
			!frame->flags || !frame->frequency || !transmitter) {
		l_free(frame);
		return;
	}

	mpdu = (const struct mmpdu_header *) frame->payload;

	memcpy(frame->src_ether_addr, mpdu->address_2, ETH_ALEN);
	memcpy(frame->dst_ether_addr, mpdu->address_1, ETH_ALEN);
	frame->signal = -30;

	if (debug)
		print_frame(mpdu, true);

	/*
	 * TODO: We could skip a round trip if the destination is local.
	 */
	send_frame(frame);

	l_free(frame);
}

static void io_register_destroy(void *user_data)
{
	if (l_queue_isempty(write_queue))
		return;

	if (!l_io_set_write_handler(io, io_write, NULL, io_register_destroy))
		l_info("set write handler failed");
}

static void create_socket_cb(struct l_timeout *timeout, void *user_data);

static void io_read_destroy(void *user_data)
{
	l_info("read socket closed, attempting reconnect");

	io = NULL;

	create_socket_cb(NULL, NULL);
}

static void register_server(void)
{
	const struct l_queue_entry *e;
	struct l_genl_msg *msg;

	if (!write_queue)
		write_queue = l_queue_new();

	for (e = l_queue_get_entries(local_radios); e; e = e->next) {
		struct radio_info *info = e->data;
		struct io_message *io_msg;

		msg = l_genl_msg_new(HWSIM_CMD_REGISTER);

		l_genl_msg_append_attr(msg, HWSIM_ATTR_ADDR_TRANSMITTER,
					6, info->addr);
		if (info->hostname)
			l_genl_msg_append_attr(msg, HWSIM_ATTR_RADIO_NAME,
					strlen(info->hostname), info->hostname);

		io_msg = l_new(struct io_message, 1);
		io_msg->msg = msg;
		io_msg->data = l_genl_msg_to_data(msg, hwsim_id, NLM_F_ACK, 0,
							0, &io_msg->size);

		l_queue_push_tail(write_queue, io_msg);
	}

	if (!l_io_set_write_handler(io, io_write, NULL, io_register_destroy))
		l_info("set write handler failed");
}

static void create_socket_cb(struct l_timeout *timeout, void *user_data)
{
	struct hostent *he;
	struct in_addr **addr_list;
	struct sockaddr_in addr;
	int fd;

	if (timeout)
		l_timeout_remove(timeout);

	he = gethostbyname(server);
	if (!he) {
		l_error("gethostbyname: %s\n", strerror(errno));
		goto failed;
	}

	addr_list = (struct in_addr **) he->h_addr_list;
	if (!addr_list) {
		l_error("No host addresses found\n");
		goto failed;
	}

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		l_error("could not create socket: %s", strerror(errno));
		goto failed;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);

	if (connect(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		close(fd);
		goto try_again;
	}

	io = l_io_new(fd);
	l_io_set_close_on_destroy(io, true);
	l_io_set_read_handler(io, io_read, NULL, io_read_destroy);

	l_info("Connected to remote server %s", server);

	register_server();

	return;

try_again:
	l_info("Cannot connect to %s:%ld, trying again in 1s", server, port);
	l_timeout_create(1, create_socket_cb, NULL, NULL);

	return;

failed:
	exit_status = EXIT_FAILURE;
	l_main_quit();
}

static void register_callback(struct l_genl_msg *msg, void *user_data)
{
	int err = l_genl_msg_get_error(msg);

	if (err < 0) {
		l_error("HWSIM_CMD_REGISTER failed: %s (%d)",
			strerror(-err), -err);

		exit_status = EXIT_FAILURE;
		l_main_quit();
		return;
	}

	l_info("Registered as a transmission medium");

	create_socket_cb(NULL, NULL);
}

static void forwarder_ready()
{
	struct l_genl_msg *msg;

	if (!l_genl_add_unicast_watch(genl, "MAC80211_HWSIM",
					unicast_handler, NULL, NULL)) {
		l_error("Failed to set unicast handler");
		goto error;
	}

	msg = l_genl_msg_new_sized(HWSIM_CMD_REGISTER, 4);
	l_genl_family_send(hwsim, msg, register_callback, NULL, NULL);

	return;

error:
	exit_status = EXIT_FAILURE;
	l_main_quit();
}

static void family_discovered(const struct l_genl_family_info *info,
							void *user_data)
{
	if (!strcmp(l_genl_family_info_get_name(info), "MAC80211_HWSIM")) {
		hwsim = l_genl_family_new(genl, "MAC80211_HWSIM");
		hwsim_id = l_genl_family_info_get_id(info);

		l_info("MAC80211_HWSIM discovered");
	} else if (!strcmp(l_genl_family_info_get_name(info), "nl80211")) {
		nl80211 = l_genl_family_new(genl, "nl80211");

		l_info("nl80211 discovered");
	}
}

static void radio_created_cb(struct l_genl_msg *msg, void *user_data)
{
	int err = -EINVAL;
	struct l_genl_attr attr;
	struct l_queue *found = user_data;
	uint8_t *tmp;

	if (!l_genl_attr_init(&attr, msg)) {
		err = l_genl_msg_get_error(msg);
		if (err < 0)
			goto error;

		tmp = l_queue_pop_head(found);
		l_free(tmp);

		if (l_queue_isempty(found)) {
			l_queue_destroy(found, l_free);
			forwarder_ready();
		}

		return;
	}


error:
	l_error("failed to create radio %s (%d)", strerror(err), err);
	exit_status = EXIT_FAILURE;
	l_main_quit();
}

static void interface_callback(struct l_genl_msg *msg, void *user_data)
{
	struct l_genl_attr attr;
	uint16_t type, len;
	const void *data;
	uint8_t *addr = NULL;
	struct l_queue *found = user_data;

	if (!l_genl_attr_init(&attr, msg)) {
		l_error("Failed to parse GET_INTERFACE");
		exit_status = EXIT_FAILURE;
		l_main_quit();
		return;
	}

	while (l_genl_attr_next(&attr, &type, &len, &data)) {
		if (type != NL80211_ATTR_MAC)
			continue;

		addr = l_memdup(data, 6);
		break;
	}

	if (!addr)
		return;

	l_queue_push_tail(found, addr);
}

static void interface_done(void *user_data)
{
	struct l_genl_msg *msg;
	struct l_queue *found = user_data;
	struct l_queue *not_found = NULL;
	const struct l_queue_entry *e;

	/* Purge the found list of any radios seen */
	for (e = l_queue_get_entries(local_radios); e; e = e->next) {
		struct radio_info *info = e->data;
		uint8_t *addr = l_queue_remove_if(found, match_bssid,
							info->addr);

		if (addr)
			l_free(addr);
		else {
			l_info("Radio not found, appending");

			if (!not_found)
				not_found = l_queue_new();

			l_queue_push_tail(not_found, l_memdup(info->addr, 6));
		}
	}

	/* Must have found some radios we aren't tracking */
	L_WARN_ON(!l_queue_isempty(found));

	l_queue_destroy(found, l_free);

	/* All radios requested already existed */
	if (l_queue_isempty(not_found)) {
		l_queue_destroy(found, l_free);

		l_info("All radios found, starting");
		forwarder_ready();
		return;
	}

	/* Some radios didn't exist, create them */
	for (e = l_queue_get_entries(not_found); e; e = e->next) {
		uint8_t *addr = e->data;

		l_info("Radio "MAC" not found, creating...",
			MAC_STR(addr));

		msg = l_genl_msg_new(HWSIM_CMD_NEW_RADIO);
		l_genl_msg_append_attr(msg, HWSIM_ATTR_DESTROY_RADIO_ON_CLOSE,
					0, NULL);
		l_genl_msg_append_attr(msg, HWSIM_ATTR_PERM_ADDR, 6,
					addr);

		/* Using not_found as a refcount at this point */
		if (!l_genl_family_send(hwsim, msg, radio_created_cb,
					not_found, NULL)) {
			l_error("failed to send CMD_NEW_RADIO");
			exit_status = EXIT_FAILURE;
			l_main_quit();
		}
	}
}

static void discovery_done(void *user_data)
{
	struct l_genl_msg *msg;

	if (!hwsim) {
		l_error("MAC80211_HWSIM doesn't exist. "
			"Load it manually using modprobe mac80211_hwsim\n");
		goto error;
	}

	if (!nl80211) {
		l_error("nl82011 doesn't exist");
		goto error;
	}

	msg = l_genl_msg_new(NL80211_CMD_GET_INTERFACE);
	if (!l_genl_family_dump(nl80211, msg, interface_callback,
				l_queue_new(), interface_done)) {
		l_error("Getting nl80211 interface information failed");
		goto error;
	}

	return;
error:
	exit_status = EXIT_FAILURE;
	l_main_quit();
}

static bool populate_radio_list(const char *mac_list, const char *host_list)
{
	char **macs = l_strsplit(mac_list, ',');
	char **hosts = NULL;
	unsigned int i;

	if (!macs)
		return false;

	if (host_list) {
		hosts = l_strsplit(host_list, ',');

		if (l_strv_length(hosts) != l_strv_length(macs)) {
			l_strv_free(macs);
			l_strv_free(hosts);

			l_error("Host list length must equal MAC list length");

			return false;
		}
	}

	for (i = 0; macs[i]; i++) {
		struct radio_info *info = l_new(struct radio_info, 1);

		if (!util_string_to_address(macs[i], info->addr)) {
			l_free(info);
			return false;
		}

		if (hosts)
			info->hostname = l_strdup(hosts[i]);

		l_info("Tracking local address "MAC, MAC_STR(info->addr));

		if (!local_radios)
			local_radios = l_queue_new();

		l_queue_push_tail(local_radios, info);
	}

	return true;
}

static void signal_handler(uint32_t signo, void *user_data)
{
	switch (signo) {
	case SIGINT:
	case SIGTERM:
		l_main_quit();
		break;
	}
}

static const struct option main_options[] = {
	{ "mac-address",	required_argument,	NULL, 'm' },
	{ "hostnames",		required_argument,	NULL, 'o' },
	{ "server",		required_argument,	NULL, 's' },
	{ "debug",		no_argument,		NULL, 'd' },
	{ "help",	 	no_argument,		NULL, 'h' },
	{ }
};

static void usage(void)
{
	printf("forwarder: Wireless frame forwarder\n");
	printf("Usage:\n");
	printf("\t-m,--mac-addresses <m1,m2,>	MACs for local radio\n");
	printf("\t-s,--server <ip>		IP of routing server\n");
	printf("\t-p,--port <port>		Port of routing server\n");
	printf("\t-d,--debug			Enable debugging\n");
}

int main(int argc, char *argv[])
{
	const char *mac_list = NULL;
	const char *port_str = NULL;
	const char *host_list = NULL;
	unsigned int t;
	char *endp;

	for (;;) {
		int opt;

		opt = getopt_long(argc, argv, "dhm:n:s:p:o:", main_options, NULL);
		if (opt < 0)
			break;

		switch (opt) {
		case 'm':
			mac_list = optarg;
			break;
		case 's':
			server = optarg;
			break;
		case 'p':
			port_str = optarg;
			break;
		case 'o':
			host_list = optarg;
			break;
		case 'd':
			debug = true;
			break;
		case 'h':
			usage();
			return EXIT_SUCCESS;
		default:
			fprintf(stderr, "unrecognized argument '%s'\n",
				argv[optind - 1]);
			return EXIT_FAILURE;
		}
	}

	if (!mac_list || !server || !port_str) {
		fprintf(stderr, "--mac-address, --server, and --port "
			"are required\n");
		return EXIT_FAILURE;
	}

	if (argc - optind > 0) {
		fprintf(stderr, "Invalid command line parameters\n");
		return EXIT_FAILURE;
	}

	l_log_set_stderr();

	if (debug)
		l_debug_enable("*");

	if (!populate_radio_list(mac_list, host_list)) {
		l_error("invalid MAC address list '%s'", mac_list);
		exit_status = EXIT_FAILURE;
		goto done;
	}

	errno = 0;

	t = port = strtoul(port_str, &endp, 0);
	if (*endp != '\0' || errno == ERANGE || port != t) {
		exit_status = EXIT_FAILURE;
		goto done;
	}

	l_info("Wireless forwarder node");

	if (!l_main_init())
		return EXIT_FAILURE;

	genl = l_genl_new();
	if (!genl) {
		l_error("Failed to initialize generic netlink");
		exit_status = EXIT_FAILURE;
		goto done;
	}

	if (!l_genl_discover_families(genl, family_discovered, NULL,
						discovery_done)) {
		l_error("Unable to start family discovery");
		l_genl_unref(genl);
		goto done;
	}

	exit_status = l_main_run_with_signal(signal_handler, NULL);

	l_genl_family_free(hwsim);
	l_genl_unref(genl);

	if (write_queue)
		l_queue_destroy(write_queue, io_message_free);

done:
	if (local_radios)
		l_queue_destroy(local_radios, l_free);

	if (io)
		l_io_destroy(io);

	l_main_exit();

	return exit_status;
}
