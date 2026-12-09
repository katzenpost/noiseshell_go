// Package predict is predictive local echo (phase 5b, PLAN section 3.4),
// mosh's prediction engine (research/04 part 1, terminaloverlay.cc)
// carried over to a byte stream.
//
// The client keeps a model of the screen (term.Screen) fed with the
// server's output. Each byte the user types is predicted against it:
// printable characters are inserted at the predicted cursor, backspace
// and left/right arrows move it, everything else makes the epoch
// tentative. Predictions in a tentative epoch are made in the background
// and shown only once one of them is confirmed. A prediction is checked
// when the server's echo_ack (an input byte offset, sent 50 ms after the
// input reached the terminal and placed in the output stream after the
// output it covers) passes its input offset: correct predictions confirm
// their epoch, an incorrect one kills its epoch or, if it was shown,
// every prediction. Whether predictions are shown at all follows mosh's
// triggers: the send interval from the smoothed round trip (SRTT
// thresholds, with underlining above the flag thresholds), and glitches,
// predictions left pending too long.
//
// Terminal draws the shown predictions over the real terminal without
// disturbing the byte stream: before the server's output is written the
// cells drawn are restored from the model, along with the cursor and the
// pen, so the terminal is in exactly the state the server's bytes
// expect; scrollback keeps working. The same overlay carries mosh's
// "Last contact N seconds ago" banner. With Never nothing is predicted
// and, but for the banner, output passes through untouched.
package predict
