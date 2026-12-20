# Virtual queue: reservation-based admission for duplicated traffic

Status: specification. Nothing here is implemented. Written 2026-12-17.

## Why

Measured on the exit (netcup) during a 10-stream download, 2026-12-17: the Starlink path held a standing queue
of 218 ms (RTT 42 ms idle, 260 ms loaded) while its budget read 160 Mbit/s and made no backoff. Every bulk
packet is duplicated onto the second path "ungated" (`fec_send.go`, `duplicate`), so a copy joins whatever
queue the line already has. A copy that lands behind 200 ms of queue arrives after the receiver has stopped
waiting for it, so it protects nothing, and the primaries on that path queue behind it. TCP then sees loss or
reordering on the fast path, repaired only by that late copy, and cuts its window.

A physical queue makes everyone wait for the real capacity of the line. A virtual queue (the model behind the
Disney Parks virtual queue systems) issues a return time instead: admissions are rationed to the capacity of
the ride, so the physical line stays short. Here the "ride" is a path, the "guest" is a packet copy, and the
"return time" is the departure slot on that path.

## Notation

For path `i` at time `t`:

| Symbol | Meaning |
|---|---|
| `mu_i` | estimated service rate of path `i` (bytes/s): the delivery rate the sender measures, not the budget ceiling |
| `d_i` | one-way propagation delay |
| `V_i(t)` | virtual finish time: the earliest time a new reservation on `i` departs |
| `w_i(t) = max(0, V_i(t) - t)` | virtual wait: reserved wire time ahead of a new arrival |
| `s` | size of a frame on the wire (payload + overhead + 28) |
| `H_p` | admission window of a primary copy (how far ahead a primary may be booked) |
| `H_c` | admission window of a redundancy copy |
| `R` | the receiver's reorder deadline (how long it waits for a missing packet before giving up) |

Reservation: a frame of size `s` arriving at `t` on path `i` is granted the slot

    T = max(t, V_i)            (its departure time)
    V_i <- T + s / mu_i        (the virtual clock advances by its service time)

Admission rule:

    grant   iff   w_i(t) <= H        where H = H_p for a primary and H_c for a copy
    refuse  otherwise                (the copy is not sent; a primary is placed on another path)

Window for a copy: a copy is worth sending only if it can still arrive before the receiver stops waiting for
the primary it protects, so

    H_c = R - (d_i - d_j) - m        j = the path carrying the primary, m = a small jitter margin

and `H_c <= 0` means that path cannot protect anything and gets no copies. Primaries use a larger window
(`H_p`, a few round trips) so a line is never starved of real traffic.

Little's law ties the standing queue to the wait: `L_i = lambda_i * W_i`. Holding `w_i <= H` bounds `L_i` to
`lambda_i * H`, whatever the offered load, which is exactly the property the physical queue lacks.

Rate estimate `mu_i`: the maximum, over the last few round trips, of the delivery rate measured on acknowledged
bytes of that path, with the budget ceiling as an upper bound. It is not the budget rate: on 2026-12-17 the
budget read 130-160 Mbit/s on lines delivering about 25-50.

## Why this keeps a switch from degrading

A switch (a path degrades, a copy is promoted, the active exit changes) is where a plain queue loses packets:
whatever is queued on the old path is stranded. With reservations:

1. Every admitted frame carries its slot `T`, so a stranded frame is re-issued on another path at the same
   priority, not at the back of that path's queue.
2. A path whose `w_i` has risen is refused new copies before it is declared down, so its queue is already short
   when the switch happens.
3. Admission only ever removes copies that could not arrive in time. It never removes a primary and never
   removes a copy that was still useful.

## Invariants (each is a test)

- I1: no redundancy copy is sent with `w_i > H_c`; no primary with `w_i > H_p`.
- I2: the set of packets delivered with the virtual queue on is a superset of the set delivered with it off, on
  the same recorded loss pattern, up to packets whose only copy would have arrived after `R`.
- I3: the standing queue measured on a path never exceeds `lambda_i * H` plus one serialisation time.
- I4: switching paths mid-flow loses no packet that the old behaviour delivered.
- I5: all existing recovery tests (SACK, repair, parity, failover replay) pass unchanged.
- I6: with `H = infinity` the behaviour is bit-for-bit the current one.

## Where it extends the existing queue

- `Budget` (`budget.go`) already keeps `next` (the pacer's virtual send time) and `ReadyAt`: `V_i` is that
  clock, charged for redundancy copies as well as primaries.
- `duplicate` / `copyTo` (`fec_send.go`) call the reservation before sending, instead of bypassing the gate.
- `TransmitQueue` (`transmit_queue.go`) paces and ages packets (no CoDel since 2026-12-19); admission sits in front of it.
- Delay control (`measure`) is fed `w_i` and the measured queue, so a standing queue is acted on even when the
  path is below half its budget.

## Build order

1. Simulator: add a TCP-like source and tail-drop buffers, and reproduce the collapse (single stream far below
   the fast line's rate). This is the failing test.
2. Reservation clock `V_i` and the admission rule for copies only, behind an off-by-default option, with I1, I3.
3. `mu_i` from delivery rate; I2, I4, I6.
4. Primary admission and re-issue on switch; I4.
5. Delay control on `w_i`.
6. Deploy to one exit with the option on, compare against the exit's own per-path stats.
