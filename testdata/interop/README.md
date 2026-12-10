# Channel interop vectors

`channel.json` records observable frame sequences of the channel layer:
given these inbound frames and local calls, an implementation sends these
outbound frames, in this order, and nothing else. They are shared with the
Rust and Lean implementations, which may structure their internals as they
like; only the frames are normative. The Go replay is
`mux/inbandmux/vectors_test.go`.

## Format

`window` is the initial window every open and open_ok carries. Each vector
is a list of steps, run in order against one fresh connection:

- `in`: the peer sends this frame.
- `out`: the next frame the implementation sends must be exactly this one.
- `act`: a local call: `open` (`type`), `cancel_open` (the opener gives up),
  `accept`, `reject` (`code`, `msg`), `serve_session` (accept and run the
  session server on the channel), `write` / `write_stderr` (`data`; `error`
  names the expected failure, `closed` or `peer_stopped_reading`),
  `echo_ack` (`input_seq`: send an echo_ack after the data written so
  far), `close_write` (eof), `close_read` (eor), `close`, `request` (`req`,
  `params`), `cancel_request` (stop waiting for it), `reply` (`ok`, to the
  last peer request).
- `expect`: a local observation: `open_ok`, `open_err` (`code`), `incoming`
  (`type`), `read` (`data`), `read_echo` (`data`, `input_seq`: read
  exactly that data, then the echo_ack at that position), `read_eof`,
  `reply` (`ok`), `request` (`req`),
  `quiet` (no frame is pending; also a barrier: the frames sent before it
  were processed), `violation` (the connection is closed as a
  protocol violation).

After the last step, unless a violation was expected, no further frame may
be pending (checked with ping/pong).

Frames are objects with `kind` (`open`, `open_ok`, `open_err`, `data`,
`stderr`, `credit`, `eof`, `eor`, `close`, `request`, `reply`,
`echo_ack`) and the
fields of that kind: `ch`, `peer_ch`, `type`, `window`, `code`, `msg`,
`n`, `id`, `req` (request kind), `ok`, `input_seq`, `output_offset`;
`data` and `params` are hex (params
are the request's CBOR map). Absent fields are zero.

## Channel ids

The ids are in-band mux ids: our first channel is 1 and the peer's channel
in these vectors is 9; a frame names the receiver's id. On a native
(QUIC) mux the channel id is the stream id on both sides and every frame
of a channel travels on its stream; the sequences per channel are the
same.

## Sessions

The `serve_session` vectors run `/bin/sh -c` commands. Their order is the
session contract: the exec reply, then all output, then eof, then
exit_status or exit_signal, then close.
