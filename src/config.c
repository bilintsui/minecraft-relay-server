/*
 * config.c: Functions for config reading
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <cjson/cJSON.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

/* section: headers (project) */
#include "basic.h"
#include "log.h"
#include "protocol/proxy.h"

/* section: headers (self) */
#include "config.h"

/* section: types */
typedef struct {
	const char *filename;
	uint8_t maxlevel;
	mksys_level level;
	const char *suffix;
} conf_validation_log;

/* section: global variables */
static char config_duperr[CONF_ADDRESSMAXLEN] = { 0 };
static const char *const config_refresh_modes[] = { [CONF_REFRESH_OFF] = "off", [CONF_REFRESH_ACTIVE] = "active", [CONF_REFRESH_ALWAYS] = "always" };
static const char *const config_untrusted_policies[] = { [CONF_UNTRUSTED_REJECT] = "reject", [CONF_UNTRUSTED_IGNORE] = "ignore", [CONF_UNTRUSTED_ACCEPT] = "accept" };

/* section: functions (local) */
static bool config_dns_refresh_parse(conf *result, const cJSON *settings, const conf_validation_log *log) {
	result->dns_refresh.active_seconds = 1800;
	if (settings == NULL) {
		return true;
	}
	if (!cJSON_IsObject(settings)) {
		MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"dns_refresh\". Expected an object%s", log->suffix);
		return false;
	}
	const cJSON *member;
	cJSON_ArrayForEach(member, settings) {
		if (strcmp(member->string, "mode") == 0) {
			result->dns_refresh.mode = config_refresh_mode(member, CONF_REFRESH_OFF);
			if (result->dns_refresh.mode == CONF_REFRESH_INVALID) {
				MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"dns_refresh.mode\". Expected off, active or always%s", log->suffix);
				return false;
			}
		} else if (strcmp(member->string, "active_seconds") == 0) {
			const double seconds = member->valuedouble;
			if (!cJSON_IsNumber(member) || !isfinite(seconds) || seconds < 60.0 || seconds > 86400.0 || (double)(uint32_t)seconds != seconds) {
				MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"dns_refresh.active_seconds\". Expected an integer from 60 to 86400%s", log->suffix);
				return false;
			}
			result->dns_refresh.active_seconds = (uint32_t)seconds;
		} else {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Unknown configuration entry in \"dns_refresh\". Expected mode or active_seconds%s", log->suffix);
			return false;
		}
	}
	return true;
}

static void config_icon_clear(conf *cfg) {
	free(cfg->icon_b64);
	cfg->icon_b64 = NULL;
	config_cache_destroy(&cfg->icon_cache);
}

static bool config_inbound_address_matches(const conf_trusted_source *source, const net_addr *peer) {
	unsigned int width = peer->family == AF_INET ? 32U : 128U;
	if (source->address.family != peer->family || source->host_bits > width) {
		return false;
	}
	const unsigned char *network = (const unsigned char *)&source->address.addr;
	const unsigned char *address = (const unsigned char *)&peer->addr;
	unsigned int prefix = width - source->host_bits;
	size_t bytes = prefix / 8U;
	unsigned int bits = prefix % 8U;
	return memcmp(network, address, bytes) == 0 && (bits == 0 || ((network[bytes] ^ address[bytes]) >> (8U - bits)) == 0);
}

static const char *config_inbound_address_parse(const char *text, conf_trusted_source *source) {
	char literal[sizeof(source->text)];
	if (text == NULL || strlen(text) >= sizeof(literal)) {
		return "an IPv4 or IPv6 address or CIDR network";
	}
	strcpy(literal, text);
	char *slash = strchr(literal, '/');
	if (slash != NULL) {
		*slash = '\0';
	}
	source->address = net_addr_parse(literal);
	if (source->address.err != NET_OK) {
		return "an IPv4 or IPv6 address or CIDR network";
	}
	unsigned int width = source->address.family == AF_INET ? 32U : 128U;
	unsigned int prefix = width;
	if (slash != NULL) {
		const char *suffix = slash + 1;
		size_t digits = strspn(suffix, "0123456789");
		if (digits == 0 || digits > 3 || suffix[digits] != '\0') {
			return "a decimal CIDR prefix length";
		}
		prefix = (unsigned int)strtoul(suffix, NULL, 10);
		if (prefix > width) {
			return width == 32U ? "an IPv4 prefix length from 0 to 32" : "an IPv6 prefix length from 0 to 128";
		}
		const unsigned char *address = (const unsigned char *)&source->address.addr;
		for (unsigned int bit = prefix; bit < width; bit++) {
			if ((address[bit / 8U] & (0x80U >> (bit % 8U))) != 0) {
				return "a CIDR network address with all host bits zero";
			}
		}
	}
	/* Removing the mapped prefix preserves the host-bit count of an aligned network. */
	source->host_bits = (uint8_t)(width - prefix);
	net_addr_unmap(&source->address);
	strcpy(source->text, text);
	return NULL;
}

static conf_error config_inbound_invalid(const conf_validation_log *log, const char *prefix, const char *field, int index, const char *expected) {
	char subscript[16] = "";
	if (index >= 0) {
		snprintf(subscript, sizeof(subscript), "[%d]", index);
	}
	MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"listen.%s%s%s\". Expected %s%s", prefix, field, subscript, expected, log->suffix);
	return CONF_ECFIELD;
}

static conf_error config_inbound_parse(conf *result, const cJSON *listen, const conf_validation_log *log) {
	const cJSON *allow = cJSON_GetObjectItemCaseSensitive(listen, "allow_proxy");
	const cJSON *settings = cJSON_GetObjectItemCaseSensitive(listen, "proxy_settings");
	if (allow != NULL && !cJSON_IsBool(allow)) {
		return config_inbound_invalid(log, "", "allow_proxy", -1, "a boolean");
	}
	result->listen.allow_proxy = cJSON_IsTrue(allow);
	if (settings != NULL && !cJSON_IsObject(settings)) {
		return config_inbound_invalid(log, "", "proxy_settings", -1, "an object");
	}
	const cJSON *member;
	cJSON_ArrayForEach(member, settings) {
		if (strcmp(member->string, "version") != 0 && strcmp(member->string, "trusted_sources") != 0 && strcmp(member->string, "untrusted_policy") != 0) {
			return config_inbound_invalid(log, "proxy_settings.", member->string, -1, "version, trusted_sources or untrusted_policy");
		}
	}
	result->listen.proxy_version = config_proxy_version(cJSON_GetObjectItemCaseSensitive(settings, "version"));
	if (result->listen.proxy_version == PROXY_PREFIX_OTHER) {
		return config_inbound_invalid(log, "proxy_settings.", "version", -1, "the number 1 or 2");
	}
	const cJSON *policy = cJSON_GetObjectItemCaseSensitive(settings, "untrusted_policy");
	if (policy != NULL) {
		size_t i = 0;
		while (i < sizeof(config_untrusted_policies) / sizeof(config_untrusted_policies[0]) && (!cJSON_IsString(policy) || strcmp(policy->valuestring, config_untrusted_policies[i]) != 0)) {
			i++;
		}
		if (i == sizeof(config_untrusted_policies) / sizeof(config_untrusted_policies[0])) {
			return config_inbound_invalid(log, "proxy_settings.", "untrusted_policy", -1, "\"reject\", \"ignore\" or \"accept\"");
		}
		result->listen.untrusted_policy = (conf_untrusted_policy)i;
	}
	const cJSON *sources = cJSON_GetObjectItemCaseSensitive(settings, "trusted_sources");
	if (sources != NULL && !cJSON_IsArray(sources)) {
		return config_inbound_invalid(log, "proxy_settings.", "trusted_sources", -1, "an array of IP addresses or CIDR networks");
	}
	static const char *const defaults[] = { "127.0.0.0/8", "::1" };
	int count = sources == NULL ? (int)(sizeof(defaults) / sizeof(defaults[0])) : cJSON_GetArraySize(sources);
	if (count == 0) {
		return CONF_ERROR_NONE;
	}
	result->listen.trusted_sources = calloc((size_t)count, sizeof(*result->listen.trusted_sources));
	if (result->listen.trusted_sources == NULL) {
		return CONF_ECMEMORY;
	}
	const cJSON *item = sources == NULL ? NULL : sources->child;
	for (int i = 0; i < count; i++) {
		const char *text = sources == NULL ? defaults[i] : cJSON_GetStringValue(item);
		conf_trusted_source *source = &result->listen.trusted_sources[i];
		const char *error = config_inbound_address_parse(text, source);
		if (error != NULL) {
			return config_inbound_invalid(log, "proxy_settings.", "trusted_sources", i, error);
		}
		for (size_t j = 0; j < result->listen.trusted_count; j++) {
			const conf_trusted_source *previous = &result->listen.trusted_sources[j];
			if (previous->host_bits == source->host_bits && config_inbound_address_matches(previous, &source->address)) {
				return config_inbound_invalid(log, "proxy_settings.", "trusted_sources", i, "a unique address or CIDR network");
			}
		}
		result->listen.trusted_count++;
		if (item != NULL) {
			item = item->next;
		}
	}
	return CONF_ERROR_NONE;
}

static bool config_jsonbool(cJSON *src, bool defaultvalue) {
	if (src == NULL) {
		return defaultvalue;
	}
	if (cJSON_IsBool(src)) {
		return cJSON_IsTrue(src);
	} else if (cJSON_IsNumber(src)) {
		return (src->valueint != 0);
	} else {
		return defaultvalue;
	}
}

static conf *config_parse_failure(cJSON *config_json, conf *result, conf_error error) {
	cJSON_Delete(config_json);
	config_destroy(result);
	errno = error;
	return NULL;
}

static bool config_port_extract(const cJSON *item, int *port) {
	if (item == NULL || !cJSON_IsNumber(item) || port == NULL) {
		return false;
	}
	/* cJSON valueint truncates fractions, so validate the original number before converting it. */
	const double value = item->valuedouble;
	if (!(value >= 0.0) || value > 65535.0 || (double)(int)value != value) {
		return false;
	}
	*port = (int)value;
	return true;
}

static void config_proxy_vhost_namelist_destroy(char **vhost_namelist, int vhost_count) {
	for (int index = 0; index < vhost_count; index++) {
		free(vhost_namelist[index]);
	}
	free(vhost_namelist);
}

static cJSON *config_proxy_parse(cJSON *src, const conf_validation_log *log) {
	int index = 0;
	cJSON *single = src->child;
	while (single != NULL) {
		cJSON *single_next = single->next;
		if (config_refresh_mode(cJSON_GetObjectItemCaseSensitive(single, "dns_refresh"), CONF_REFRESH_OFF) == CONF_REFRESH_INVALID) {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"proxy[%d].dns_refresh\". Expected off, active or always%s", index, log->suffix);
			errno = CONF_ECFIELD;
			return NULL;
		}
		const cJSON *racing = cJSON_GetObjectItemCaseSensitive(single, "happy_eyeballs");
		if (racing != NULL && !cJSON_IsBool(racing)) {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"proxy[%d].happy_eyeballs\". Expected a boolean%s", index, log->suffix);
			errno = CONF_ECFIELD;
			return NULL;
		}
		const cJSON *failover = cJSON_GetObjectItemCaseSensitive(single, "srv_failover");
		if (failover != NULL && !cJSON_IsBool(failover)) {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"proxy[%d].srv_failover\". Expected a boolean%s", index, log->suffix);
			errno = CONF_ECFIELD;
			return NULL;
		}
		if (cJSON_IsTrue(failover) && cJSON_GetObjectItemCaseSensitive(single, "port") != NULL) {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"proxy[%d].srv_failover\". Omit port to use SRV failover%s", index, log->suffix);
			errno = CONF_ECFIELD;
			return NULL;
		}
		if (config_proxy_version(cJSON_GetObjectItemCaseSensitive(single, "pheader_version")) == PROXY_PREFIX_OTHER) {
			MKSYS_LOG(log->filename, log->maxlevel, log->level, "Invalid configuration entry \"proxy[%d].pheader_version\". Expected the number 1 or 2%s", index, log->suffix);
			errno = CONF_ECFIELD;
			return NULL;
		}
		index++;
		bool single_valid = true;
		cJSON *single_vhost = cJSON_GetObjectItemCaseSensitive(single, "vhost");
		if (single_vhost == NULL) {
			single_valid = false;
		} else if (!cJSON_IsArray(single_vhost)) {
			if (!cJSON_IsString(single_vhost)) {
				single_valid = false;
			} else {
				char *vhost = (char *)malloc(strlen(single_vhost->valuestring) + 1);
				if (vhost == NULL) {
					errno = CONF_ECMEMORY;
					return NULL;
				}
				strcpy(vhost, single_vhost->valuestring);
				cJSON_DeleteItemFromObjectCaseSensitive(single, "vhost");
				single_vhost = cJSON_AddArrayToObject(single, "vhost");
				cJSON *item_vhost = cJSON_CreateString(vhost);
				free(vhost);
				if ((single_vhost == NULL) || (item_vhost == NULL) || (!cJSON_AddItemToArray(single_vhost, item_vhost))) {
					cJSON_Delete(item_vhost);
					errno = CONF_ECMEMORY;
					return NULL;
				}
			}
		} else {
			cJSON *single_member = NULL;
			cJSON_ArrayForEach(single_member, single_vhost) {
				if (!cJSON_IsString(single_member)) {
					single_valid = false;
				}
			}
			if (!cJSON_GetArraySize(single_vhost)) {
				single_valid = false;
			}
		}
		if (single_valid) {
			cJSON *single_address = cJSON_GetObjectItemCaseSensitive(single, "address");
			if ((single_address == NULL) || (!cJSON_IsString(single_address))) {
				single_valid = false;
			}
		}
		if (single_valid) {
			cJSON *single_port = cJSON_GetObjectItemCaseSensitive(single, "port");
			if (single_port != NULL) {
				int port;
				if (!config_port_extract(single_port, &port)) {
					single_valid = false;
				}
			}
		}
		if (!single_valid) {
			cJSON_DetachItemViaPointer(src, single);
			cJSON_Delete(single);
		}
		single = single_next;
	}
	if (src->child == NULL) {
		errno = CONF_ECPROXY;
		return NULL;
	}
	cJSON *result = cJSON_Duplicate(src, 1);
	if (result == NULL) {
		errno = CONF_ECMEMORY;
		return NULL;
	}
	int dupdet_count = 0;
	char **vhost_namelist = NULL;
	cJSON *rec_result = NULL;
	cJSON_ArrayForEach(rec_result, result) {
		cJSON *result_vhostname = cJSON_GetObjectItemCaseSensitive(rec_result, "vhost");
		cJSON *rec_result_vhostname = NULL;
		cJSON_ArrayForEach(rec_result_vhostname, result_vhostname) {
			if (dupdet_count == 0) {
				vhost_namelist = (char **)calloc(1, sizeof(char **));
				if (vhost_namelist == NULL) {
					cJSON_Delete(result);
					errno = CONF_ECMEMORY;
					return NULL;
				}
				vhost_namelist[dupdet_count] = (char *)malloc(strlen(rec_result_vhostname->valuestring) + 1);
				if (vhost_namelist[dupdet_count] == NULL) {
					config_proxy_vhost_namelist_destroy(vhost_namelist, dupdet_count);
					cJSON_Delete(result);
					errno = CONF_ECMEMORY;
					return NULL;
				}
				strcpy(vhost_namelist[dupdet_count], rec_result_vhostname->valuestring);
				dupdet_count++;
				continue;
			}
			for (int i = 0; i < dupdet_count; i++) {
				if (strcasecmp(vhost_namelist[i], rec_result_vhostname->valuestring) == 0) {
					snprintf(config_duperr, sizeof(config_duperr), "%s", rec_result_vhostname->valuestring);
					config_proxy_vhost_namelist_destroy(vhost_namelist, dupdet_count);
					cJSON_Delete(result);
					errno = CONF_ECPROXYDUP;
					return NULL;
				}
				if (i == (dupdet_count - 1)) {
					char **vhost_namelist_new = (char **)realloc(vhost_namelist, (dupdet_count + 1) * sizeof(char **));
					if (vhost_namelist_new == NULL) {
						config_proxy_vhost_namelist_destroy(vhost_namelist, dupdet_count);
						cJSON_Delete(result);
						errno = CONF_ECMEMORY;
						return NULL;
					}
					vhost_namelist = vhost_namelist_new;
					vhost_namelist[dupdet_count] = (char *)malloc(strlen(rec_result_vhostname->valuestring) + 1);
					if (vhost_namelist[dupdet_count] == NULL) {
						config_proxy_vhost_namelist_destroy(vhost_namelist, dupdet_count);
						cJSON_Delete(result);
						errno = CONF_ECMEMORY;
						return NULL;
					}
					strcpy(vhost_namelist[dupdet_count], rec_result_vhostname->valuestring);
					dupdet_count++;
					break;
				}
			}
		}
	}
	config_proxy_vhost_namelist_destroy(vhost_namelist, dupdet_count);
	cJSON_Delete(src);
	errno = 0;
	return result;
}

static conf *config_parse(const void *config_raw, size_t config_size, const conf_validation_log *validation_log) {
	cJSON *config_json = cJSON_ParseWithLength(config_raw, config_size);
	if (config_json == NULL) {
		errno = CONF_ERPARSE;
		return NULL;
	}
	conf *result = (conf *)calloc(1, sizeof(conf));
	if (result == NULL) {
		return config_parse_failure(config_json, NULL, CONF_ECMEMORY);
	}
	const char *config_default_log_filename = "/var/log/mcrelay/access.log";
	result->log.filename = (char *)malloc(strlen(config_default_log_filename) + 1);
	if (result->log.filename == NULL) {
		return config_parse_failure(config_json, result, CONF_ECMEMORY);
	}
	strcpy(result->log.filename, config_default_log_filename);
	result->log.level = MKSYS_LEVEL_INFORMATION;
	cJSON *config_json_log = cJSON_GetObjectItemCaseSensitive(config_json, "log");
	if (config_json_log != NULL) {
		cJSON *config_json_log_filename = cJSON_GetObjectItemCaseSensitive(config_json_log, "filename");
		if (config_json_log_filename != NULL) {
			if (cJSON_IsString(config_json_log_filename)) {
				if (config_json_log_filename->valuestring != NULL) {
					char *result_log_filename_new = (char *)realloc(result->log.filename, strlen(config_json_log_filename->valuestring) + 1);
					if (result_log_filename_new == NULL) {
						return config_parse_failure(config_json, result, CONF_ECMEMORY);
					}
					result->log.filename = result_log_filename_new;
					strcpy(result->log.filename, config_json_log_filename->valuestring);
				}
			}
		}
		cJSON *config_json_log_level = cJSON_GetObjectItemCaseSensitive(config_json_log, "level");
		if (config_json_log_level != NULL) {
			if (cJSON_IsNumber(config_json_log_level)) {
				result->log.level = config_json_log_level->valueint;
			}
		}
	}
	const char *config_default_listen_address = "::";
	result->listen.address = (char *)malloc(strlen(config_default_listen_address) + 1);
	if (result->listen.address == NULL) {
		return config_parse_failure(config_json, result, CONF_ECMEMORY);
	}
	strcpy(result->listen.address, config_default_listen_address);
	result->listen.port = 25565;
	cJSON *config_json_listen = cJSON_GetObjectItemCaseSensitive(config_json, "listen");
	conf_error inbound = config_inbound_parse(result, config_json_listen, validation_log);
	if (inbound != CONF_ERROR_NONE) {
		return config_parse_failure(config_json, result, inbound);
	}
	if (config_json_listen != NULL) {
		cJSON *config_json_listen_address = cJSON_GetObjectItemCaseSensitive(config_json_listen, "address");
		if (config_json_listen_address != NULL) {
			if (cJSON_IsString(config_json_listen_address)) {
				if (config_json_listen_address->valuestring != NULL) {
					char *result_listen_address_new = (char *)realloc(result->listen.address, strlen(config_json_listen_address->valuestring) + 1);
					if (result_listen_address_new == NULL) {
						return config_parse_failure(config_json, result, CONF_ECMEMORY);
					}
					result->listen.address = result_listen_address_new;
					strcpy(result->listen.address, config_json_listen_address->valuestring);
				}
			}
		}
		cJSON *config_json_listen_port = cJSON_GetObjectItemCaseSensitive(config_json_listen, "port");
		if (config_json_listen_port != NULL) {
			int port;
			if (!config_port_extract(config_json_listen_port, &port)) {
				return config_parse_failure(config_json, result, CONF_ECLISTENPORT);
			}
			result->listen.port = (in_port_t)port;
		}
	}
	if (!config_dns_refresh_parse(result, cJSON_GetObjectItemCaseSensitive(config_json, "dns_refresh"), validation_log)) {
		return config_parse_failure(config_json, result, CONF_ECFIELD);
	}
	cJSON *config_json_metrics = cJSON_GetObjectItemCaseSensitive(config_json, "metrics");
	if (config_json_metrics != NULL) {
		if (!cJSON_IsObject(config_json_metrics)) {
			return config_parse_failure(config_json, result, CONF_ECMETRICS);
		}
		cJSON *config_json_metrics_interval = cJSON_GetObjectItemCaseSensitive(config_json_metrics, "interval");
		if (config_json_metrics_interval != NULL) {
			if (!cJSON_IsNumber(config_json_metrics_interval)) {
				return config_parse_failure(config_json, result, CONF_ECMETRICS);
			}
			const double interval = config_json_metrics_interval->valuedouble;
			if (!isfinite(interval) || interval < 0.0 || interval > CONF_METRICS_MAXIMUM_INTERVAL || (interval > 0.0 && interval < CONF_METRICS_MINIMUM_INTERVAL)
				|| (double)(uint32_t)interval != interval) {
				return config_parse_failure(config_json, result, CONF_ECMETRICS);
			}
			result->metrics.interval = (uint32_t)interval;
		}
	}
	cJSON *config_json_icon = cJSON_GetObjectItemCaseSensitive(config_json, "icon");
	if (cJSON_IsString(config_json_icon) && config_json_icon->valuestring != NULL && config_json_icon->valuestring[0] != '\0') {
		result->icon_path = (char *)malloc(strlen(config_json_icon->valuestring) + 1);
		if (result->icon_path == NULL) {
			return config_parse_failure(config_json, result, CONF_ECMEMORY);
		}
		strcpy(result->icon_path, config_json_icon->valuestring);
	} else {
		result->icon_path = NULL;
	}
	result->icon_b64 = NULL;
	cJSON *config_json_proxy_source = cJSON_GetObjectItemCaseSensitive(config_json, "proxy");
	if (config_json_proxy_source == NULL) {
		return config_parse_failure(config_json, result, CONF_ECPROXY);
	}
	cJSON *config_json_proxy = cJSON_Duplicate(config_json_proxy_source, 1);
	if (config_json_proxy == NULL) {
		return config_parse_failure(config_json, result, CONF_ECMEMORY);
	}
	cJSON_Delete(config_json);
	if (!cJSON_IsArray(config_json_proxy)) {
		cJSON_Delete(config_json_proxy);
		config_destroy(result);
		errno = CONF_ECPROXY;
		return NULL;
	}
	if (!cJSON_GetArraySize(config_json_proxy)) {
		cJSON_Delete(config_json_proxy);
		config_destroy(result);
		errno = CONF_ECPROXY;
		return NULL;
	}
	cJSON *config_json_proxy_parsed = config_proxy_parse(config_json_proxy, validation_log);
	if (errno) {
		cJSON_Delete(config_json_proxy);
		config_destroy(result);
		return NULL;
	}
	result->proxy = config_json_proxy_parsed;
	errno = 0;
	return result;
}

static bool config_string_duplicate(const char *source, char **result) {
	if (source == NULL) {
		return true;
	}
	size_t length = strlen(source);
	if (length == SIZE_MAX) {
		errno = EOVERFLOW;
		return false;
	}
	*result = malloc(length + 1U);
	if (*result == NULL) {
		errno = ENOMEM;
		return false;
	}
	memcpy(*result, source, length + 1U);
	return true;
}

/* section: functions (exported) */
void config_cache_commit(conf_cache *target, conf_cache *candidate) {
	if (target == NULL || candidate == NULL || target == candidate) {
		return;
	}
	config_cache_destroy(target);
	target->data = candidate->data;
	target->size = candidate->size;
	candidate->data = NULL;
	candidate->size = 0;
}

void config_cache_destroy(conf_cache *target) {
	if (target != NULL) {
		free(target->data);
		target->data = NULL;
		target->size = 0;
	}
}

bool config_clone(const conf *source, conf **result) {
	if (source == NULL || source->proxy == NULL || result == NULL || *result != NULL) {
		errno = EINVAL;
		return false;
	}
	conf *candidate = NULL;
	if (!config_clone_runtime(source, &candidate)) {
		return false;
	}
	candidate->proxy = cJSON_Duplicate(source->proxy, 1);
	if (candidate->proxy == NULL) {
		config_destroy(candidate);
		errno = ENOMEM;
		return false;
	}
	*result = candidate;
	errno = 0;
	return true;
}

bool config_clone_runtime(const conf *source, conf **result) {
	if (source == NULL || source->log.filename == NULL || source->listen.address == NULL || result == NULL || *result != NULL
		|| (source->listen.trusted_count != 0 && source->listen.trusted_sources == NULL) || (source->icon_cache.data == NULL) != (source->icon_cache.size == 0)) {
		errno = EINVAL;
		return false;
	}
	conf *candidate = calloc(1, sizeof(*candidate));
	if (candidate == NULL) {
		errno = ENOMEM;
		return false;
	}
	candidate->listen.port = source->listen.port;
	candidate->listen.allow_proxy = source->listen.allow_proxy;
	candidate->listen.proxy_version = source->listen.proxy_version;
	candidate->listen.untrusted_policy = source->listen.untrusted_policy;
	if (source->listen.trusted_count != 0) {
		candidate->listen.trusted_sources = calloc(source->listen.trusted_count, sizeof(*candidate->listen.trusted_sources));
		if (candidate->listen.trusted_sources == NULL) {
			config_destroy(candidate);
			errno = ENOMEM;
			return false;
		}
		memcpy(candidate->listen.trusted_sources, source->listen.trusted_sources, source->listen.trusted_count * sizeof(*candidate->listen.trusted_sources));
		candidate->listen.trusted_count = source->listen.trusted_count;
	}
	candidate->log.level = source->log.level;
	candidate->dns_refresh = source->dns_refresh;
	candidate->metrics.interval = source->metrics.interval;
	if (!config_string_duplicate(source->log.filename, &candidate->log.filename) || !config_string_duplicate(source->listen.address, &candidate->listen.address)
		|| !config_string_duplicate(source->icon_path, &candidate->icon_path) || !config_string_duplicate(source->icon_b64, &candidate->icon_b64)) {
		config_destroy(candidate);
		return false;
	}
	if (source->icon_cache.size > 0) {
		candidate->icon_cache.data = malloc(source->icon_cache.size);
		if (candidate->icon_cache.data == NULL) {
			config_destroy(candidate);
			errno = ENOMEM;
			return false;
		}
		memcpy(candidate->icon_cache.data, source->icon_cache.data, source->icon_cache.size);
		candidate->icon_cache.size = source->icon_cache.size;
	}
	*result = candidate;
	errno = 0;
	return true;
}

void config_destroy(conf *target) {
	if (target != NULL) {
		free(target->log.filename);
		free(target->listen.address);
		free(target->listen.trusted_sources);
		free(target->icon_path);
		config_icon_clear(target);
		config_proxy_discard(target);
		free(target);
	}
}

void config_dumper(conf *src) {
	printf("Config Detail:\n");
	printf("\n[LOG]\n");
	printf("Filename\t%s\n", src->log.filename);
	printf("Level\t\t%d\n", src->log.level);
	printf("\n[LISTEN]\n");
	printf("Address\t\t%s\n", src->listen.address);
	printf("Port\t\t%d\n", src->listen.port);
	printf("AllowProxy\t%s\n", src->listen.allow_proxy ? "true" : "false");
	printf("ProxyVersion\t%u\n", (unsigned)src->listen.proxy_version);
	printf("TrustedSources\t[");
	for (size_t i = 0; i < src->listen.trusted_count; i++) {
		printf("%s%s", i == 0 ? "" : ", ", src->listen.trusted_sources[i].text);
	}
	printf("]\nUntrustedPolicy\t%s\n", config_untrusted_policies[src->listen.untrusted_policy]);
	printf("\n[METRICS]\n");
	printf("Interval\t%u\n", src->metrics.interval);
	printf("\n[DNS_REFRESH]\n");
	printf("Mode\t\t%s\n", config_refresh_modes[src->dns_refresh.mode]);
	printf("ActiveSeconds\t%u\n", src->dns_refresh.active_seconds);
	printf("\n[ICON]\t\t");
	if (src->icon_path != NULL && src->icon_path[0] != '\0') {
		printf("%s\n", src->icon_path);
	} else {
		printf("<default>\n");
	}
	cJSON *proxy = src->proxy;
	cJSON *single = NULL;
	int proxy_count = 1;
	cJSON_ArrayForEach(single, proxy) {
		printf("\n[PROXY #%d]\n", proxy_count);
		cJSON *single_vhost = cJSON_GetObjectItemCaseSensitive(single, "vhost");
		cJSON *recvhost = NULL;
		int vhost_count = 1;
		cJSON_ArrayForEach(recvhost, single_vhost) {
			if (cJSON_IsString(recvhost)) {
				printf("vHost #%d\t%s\n", vhost_count, recvhost->valuestring);
				vhost_count++;
			}
		}
		printf("Address\t\t%s\n", cJSON_GetObjectItemCaseSensitive(single, "address")->valuestring);
		cJSON *single_port = cJSON_GetObjectItemCaseSensitive(single, "port");
		if (single_port == NULL) {
			printf("Port\t\t<SRV>\n");
		} else {
			printf("Port\t\t%d\n", single_port->valueint);
		}
		if (config_jsonbool(cJSON_GetObjectItemCaseSensitive(single, "rewrite"), false)) {
			printf("Rewrite\t\ttrue\n");
		} else {
			printf("Rewrite\t\tfalse\n");
		}
		if (config_jsonbool(cJSON_GetObjectItemCaseSensitive(single, "pheader"), false)) {
			printf("PHeader\t\ttrue\n");
		} else {
			printf("PHeader\t\tfalse\n");
		}
		printf("PHeaderVersion\t%u\n", (unsigned)config_proxy_version(cJSON_GetObjectItemCaseSensitive(single, "pheader_version")));
		printf("DNSRefresh\t%s\n", config_refresh_modes[config_refresh_mode(cJSON_GetObjectItemCaseSensitive(single, "dns_refresh"), src->dns_refresh.mode)]);
		printf("HappyEyeballs\t%s\n", cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(single, "happy_eyeballs")) ? "false" : "true");
		printf("SRVFailover\t%s\n", cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(single, "srv_failover")) ? "true" : "false");
		proxy_count++;
	}
}

const char *config_errmsg(conf_error err) {
	switch (err) {
		case CONF_EROPENFAIL:
			return "Cannot read config file: ";
		case CONF_EROPENEMPTY:
			return "Empty config file: ";
		case CONF_EROPENLARGE:
			return "Error in configurations: File too large (5MB)";
		case CONF_ERMEMORY:
			return "Error in configurations: Failed to allocate memory when reading file";
		case CONF_ERPARSE:
			return "Error in configurations: Not a valid JSON format";
		case CONF_ECMEMORY:
			return "Error in processing configurations: Failed to allocate memory during internal processing";
		case CONF_ECLISTENPORT:
			return "Error in configurations: Entry \"listen.port\" must be an unsigned short integer (0-65535)";
		case CONF_ECMETRICS:
			return "Error in configurations: Entry \"metrics.interval\" must be 0 or an integer from 300 to 86400";
		case CONF_ECPROXY:
			return "Error in configurations: Entry \"proxy\" is missing";
		case CONF_ECPROXYDUP:
			return "Error in configurations: Duplication found in proxy virtual hostnames";
		default:
			return NULL;
	}
}

/*
 * Load and base64-encode the icon file specified in cfg->icon_path.
 * Successfully encoded source content is cached in cfg->icon_cache.
 * A NULL cfg->icon_path clears any previously loaded icon. Read or
 * encoding failures keep the last known good cfg->icon_b64 and
 * cfg->icon_cache so a transient I/O error does not drop the active
 * icon. Return true when the requested icon state is ready and false
 * when loading failed. failure_action describes the state retained by
 * the caller and is included in failure messages.
 */
bool config_icon_load(conf *cfg, const char *logfile, uint8_t loglevel, const char *failure_action) {
	if (cfg == NULL || failure_action == NULL) {
		return false;
	}
	if (cfg->icon_path == NULL) {
		config_icon_clear(cfg);
		return true;
	}
	void *icon_raw = NULL;
	ssize_t icon_size = freadall(cfg->icon_path, &icon_raw, false);
	if (icon_size > 0) {
		if ((cfg->icon_cache.data != NULL) && (cfg->icon_cache.size == (size_t)icon_size) && (memcmp(cfg->icon_cache.data, icon_raw, cfg->icon_cache.size) == 0)) {
			free(icon_raw);
			return true;
		}
		size_t blocks = icon_size / 3;
		size_t b64_size = (blocks + (icon_size % 3 > 0)) * 4;
		if (b64_size > CONF_ICON_B64MAX) {
			free(icon_raw);
			MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "Icon too large (base64: %zu > %u bytes), %s.", b64_size, CONF_ICON_B64MAX, failure_action);
		} else {
			char *icon_b64 = (char *)malloc(b64_size + 1);
			if (icon_b64 != NULL) {
				base64_encode(icon_b64, b64_size, icon_raw, icon_size);
				icon_b64[b64_size] = '\0';
				config_icon_clear(cfg);
				cfg->icon_b64 = icon_b64;
				cfg->icon_cache.data = icon_raw;
				cfg->icon_cache.size = (size_t)icon_size;
				return true;
			} else {
				free(icon_raw);
				MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "No memory for icon, %s.", failure_action);
			}
		}
	} else {
		free(icon_raw);
		if (icon_size == 0) {
			MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "Icon file %s is empty, %s.", cfg->icon_path, failure_action);
		} else if (icon_size == -1) {
			switch (errno) {
				case FREADALL_ERFAIL:
					MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "Cannot open icon file %s, %s.", cfg->icon_path, failure_action);
					break;
				case FREADALL_ELARGE:
					MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "Icon file %s too large, %s.", cfg->icon_path, failure_action);
					break;
				case FREADALL_ENOMEM:
					MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "No memory to read icon file %s, %s.", cfg->icon_path, failure_action);
					break;
				default:
					MKSYS_LOG(logfile, loglevel, MKSYS_LEVEL_WARNING, "Cannot read icon file %s, %s.", cfg->icon_path, failure_action);
					break;
			}
		}
	}
	return false;
}

void config_log_duplicate_error(const char *logfile, uint8_t maxlevel, mksys_level msglevel, const char *suffix) {
	const char *const base = config_errmsg(CONF_ECPROXYDUP);
	if (config_duperr[0] != '\0') {
		MKSYS_LOG(logfile, maxlevel, msglevel, "%s. Affected: \"%s\"%s", base, config_duperr, suffix);
		config_duperr[0] = '\0';
	} else {
		MKSYS_LOG(logfile, maxlevel, msglevel, "%s%s", base, suffix);
	}
}

bool config_peer_trusted(const conf *config, net_addr address) {
	if (config == NULL || address.err != NET_OK || (address.family != AF_INET && address.family != AF_INET6)) {
		return false;
	}
	net_addr_unmap(&address);
	for (size_t i = 0; i < config->listen.trusted_count; i++) {
		if (config_inbound_address_matches(&config->listen.trusted_sources[i], &address)) {
			return true;
		}
	}
	return false;
}

void config_proxy_discard(conf *target) {
	if (target != NULL && target->proxy != NULL) {
		cJSON_Delete(target->proxy);
		target->proxy = NULL;
	}
}

/*
 * Successfully parsed raw content is returned through candidate_cache.
 * The caller must explicitly commit or destroy it, so later preparation
 * failures cannot make the active cache represent an inactive config.
 */
conf_read_status config_read(const char *filename, const conf_cache *active_cache, conf_cache *candidate_cache, conf **result) {
	return config_read_with_log(filename, active_cache, candidate_cache, result, NULL, MKSYS_LEVEL_ALL);
}

conf_read_status config_read_with_log(const char *filename, const conf_cache *active_cache, conf_cache *candidate_cache, conf **result, const char *active_log, uint8_t maxlevel) {
	if (result != NULL) {
		*result = NULL;
	}
	if ((filename == NULL) || (active_cache == NULL) || (candidate_cache == NULL) || (result == NULL) || (active_cache == candidate_cache) || (candidate_cache->data != NULL)
		|| (candidate_cache->size != 0)) {
		errno = CONF_EARGUMENT;
		return CONF_READ_ERROR;
	}
	void *config_raw = NULL;
	ssize_t config_size = freadall(filename, &config_raw, DEBUG_MODE);
	if (config_size <= 0) {
		if (config_size == 0) {
			errno = CONF_EROPENEMPTY;
		} else if (config_size == -1) {
			switch (errno) {
				case FREADALL_ERFAIL:
					errno = CONF_EROPENFAIL;
					break;
				case FREADALL_ELARGE:
					errno = CONF_EROPENLARGE;
					break;
				case FREADALL_ENOMEM:
					errno = CONF_ERMEMORY;
					break;
			}
		}
		return CONF_READ_ERROR;
	}
	if ((active_cache->data != NULL) && (active_cache->size == (size_t)config_size) && (memcmp(active_cache->data, config_raw, active_cache->size) == 0)) {
		free(config_raw);
		errno = 0;
		return CONF_READ_UNCHANGED;
	}
	const conf_validation_log validation_log = active_log == NULL
		? (conf_validation_log){ MKSYS_NOLOGFILE, MKSYS_LEVEL_ALL, MKSYS_LEVEL_CRITICAL, "." }
		: (conf_validation_log){ active_log, maxlevel, MKSYS_LEVEL_WARNING, ", will keep your old configurations" };
	conf *config_new = config_parse(config_raw, config_size, &validation_log);
	if (config_new == NULL) {
		int error_code = errno;
		free(config_raw);
		errno = error_code;
		return CONF_READ_ERROR;
	}
	candidate_cache->data = config_raw;
	candidate_cache->size = (size_t)config_size;
	*result = config_new;
	errno = 0;
	return CONF_READ_CHANGED;
}
