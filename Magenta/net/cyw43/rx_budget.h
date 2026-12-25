#ifndef MAGENTA_RX_BUDGET_H
#define MAGENTA_RX_BUDGET_H

#include <stdint.h>

/*
 * CPU budget of Task_Cyw43 (leaky bucket, wrap-safe microsecond clock).
 *
 * The level grows with the time spent working and drains at the same rate while the task is idle.
 * When it reaches RX_BUDGET_MAX_US the task must rest until the bucket is empty, so in any interval
 * of length L it works at most L/2 + RX_BUDGET_MAX_US plus one packet, whatever the radio receives.
 */
#define RX_BUDGET_MAX_US 5000U

typedef struct {
    uint32_t level_us;
    uint32_t last_us;
} rx_budget_t;

/* The task starts (or resumes) working after an idle period. */
static inline void rx_budget_start(rx_budget_t *b, uint32_t now_us) {
    uint32_t idle = now_us - b->last_us;
    b->level_us = (b->level_us > idle) ? (b->level_us - idle) : 0U;
    b->last_us  = now_us;
}

/* Accounts the work done so far. Returns how many ms to rest, 0 to go on. */
static inline uint32_t rx_budget_charge(rx_budget_t *b, uint32_t now_us) {
    b->level_us += now_us - b->last_us;
    b->last_us   = now_us;
    return (b->level_us >= RX_BUDGET_MAX_US) ? ((b->level_us + 999U) / 1000U) : 0U;
}

#endif /* MAGENTA_RX_BUDGET_H */
