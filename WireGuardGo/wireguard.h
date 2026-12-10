#ifndef SNATCH_WIREGUARD_GO_H
#define SNATCH_WIREGUARD_GO_H

#include <stdint.h>

typedef void (*wg_logger_fn_t)(void *context, int level, const char *msg);

extern void wgSetLogger(void *context, wg_logger_fn_t logger_fn);
extern int32_t wgTurnOn(const char *settings, int32_t tun_fd);
extern void wgTurnOff(int32_t handle);
extern int64_t wgSetConfig(int32_t handle, const char *settings);
extern void wgBumpSockets(int32_t handle);
extern char *wgGetStats(int32_t handle);
extern const char *wgVersion(void);

#endif
