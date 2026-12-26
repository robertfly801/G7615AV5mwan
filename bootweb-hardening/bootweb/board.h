/* SPDX-License-Identifier: GPL-2.0 */
/* board.h — compile-time board dispatcher. Exactly one board define
 * from the Makefile (BOOTWEB_BOARD_G7615AV5 / BOOTWEB_BOARD_G7615V2);
 * no define is an error (host tests pass AV5 explicitly). Board constants live in the per-board
 * headers only; Python tools read them via --board. */
#ifndef BOOTWEB_BOARD_H
#define BOOTWEB_BOARD_H
#if defined(BOOTWEB_BOARD_G7615V2) && defined(BOOTWEB_BOARD_G7615AV5)
#error "exactly one BOOTWEB_BOARD_* define"
#elif defined(BOOTWEB_BOARD_G7615V2)
#include "board_g7615v2.h"
#elif defined(BOOTWEB_BOARD_G7615AV5)
#include "board_g7615av5.h"
#else
#error "define BOOTWEB_BOARD_G7615AV5 or BOOTWEB_BOARD_G7615V2"
#endif
#endif
