package fingerprint

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/katzenpost/noiseshell_go/keyfile"
)

const (
	// Prefix is keyfile.Fingerprint's prefix.
	Prefix = keyfile.FingerprintPrefix
	// DigestSize is the size of the BLAKE2b-256 digest a fingerprint encodes.
	DigestSize = 32
	// WordCount words of wordBits bits each: 66 bits.
	WordCount = 6
	// ArtSize is the identicon's width and height in cells.
	ArtSize = 8

	wordlistSize = 2048
	wordBits     = 11
	// artOffset is the first digest byte of the identicon cells, after the
	// bytes the words use; colourOffset the first of its three hue bytes.
	artOffset    = 9
	colourOffset = artOffset + ArtSize*ArtSize/2*cellBits/8
	cellBits     = 2
	cellWidth    = 2
	// Colour: three hues a third of the wheel apart, turned by one byte.
	saturation = 0.7
	lightness  = 0.55
)

// ErrFingerprint is a string that is not a BLAKE2b fingerprint.
var ErrFingerprint = errors.New("fingerprint: not a " + Prefix + " fingerprint")

//go:embed wordlist.txt
var wordlistText string

var words = strings.Fields(wordlistText)

// plainCells are the cells without colour, by cell value.
var plainCells = [4]string{"  ", "██", "▓▓", "░░"}

const (
	frameTopLeft     = "┌"
	frameTopRight    = "┐"
	frameBottomLeft  = "└"
	frameBottomRight = "┘"
	frameSide        = "│"
	frameLine        = "─"
	ansiReset        = "\x1b[0m"
	ansiFG           = "\x1b[38;2;%d;%d;%dm"
)

func digest(fp string) ([]byte, error) {
	b64, ok := strings.CutPrefix(fp, Prefix)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrFingerprint, fp)
	}
	d, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil || len(d) != DigestSize {
		return nil, fmt.Errorf("%w: %q", ErrFingerprint, fp)
	}
	return d, nil
}

// Words returns the fingerprint's word phrase: WordCount BIP-39 words.
func Words(fp string) (string, error) {
	d, err := digest(fp)
	if err != nil {
		return "", err
	}
	out := make([]string, WordCount)
	for i := range out {
		idx := 0
		for b := 0; b < wordBits; b++ {
			bit := i*wordBits + b
			idx = idx<<1 | int(d[bit/8]>>(7-bit%8)&1)
		}
		out[i] = words[idx]
	}
	return strings.Join(out, " "), nil
}

// Art returns the fingerprint's identicon in a frame, one line per row,
// with 24-bit ANSI colour when colour is set.
func Art(fp string, colour bool) (string, error) {
	d, err := digest(fp)
	if err != nil {
		return "", err
	}
	var palette [4]string
	for i := 1; i < len(palette); i++ {
		hue := math.Mod(float64(d[colourOffset])*360/256+float64(i-1)*120, 360)
		r, g, b := hsl(hue, saturation, lightness)
		palette[i] = fmt.Sprintf(ansiFG, r, g, b) + plainCells[1] + ansiReset
	}
	palette[0] = plainCells[0]
	var sb strings.Builder
	edge := strings.Repeat(frameLine, ArtSize*cellWidth)
	sb.WriteString(frameTopLeft + edge + frameTopRight + "\n")
	half := ArtSize / 2
	for row := 0; row < ArtSize; row++ {
		cells := make([]int, ArtSize)
		for col := 0; col < half; col++ {
			bit := (row*half + col) * cellBits
			v := int(d[artOffset+bit/8]>>(6-bit%8)) & (1<<cellBits - 1)
			cells[col], cells[ArtSize-1-col] = v, v
		}
		sb.WriteString(frameSide)
		for _, v := range cells {
			if colour {
				sb.WriteString(palette[v])
			} else {
				sb.WriteString(plainCells[v])
			}
		}
		sb.WriteString(frameSide + "\n")
	}
	sb.WriteString(frameBottomLeft + edge + frameBottomRight + "\n")
	return sb.String(), nil
}

// Show is the identicon, the fingerprint with its scheme, and the words:
// what a person compares.
func Show(fp, scheme string, colour bool) (string, error) {
	art, err := Art(fp, colour)
	if err != nil {
		return "", err
	}
	w, err := Words(fp)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s %s\nwords: %s\n", art, fp, scheme, w), nil
}

// hsl converts hue (degrees), saturation and lightness to 8-bit RGB.
func hsl(h, s, l float64) (uint8, uint8, uint8) {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	var r, g, b float64
	switch {
	case h < 60:
		r, g = c, x
	case h < 120:
		r, g = x, c
	case h < 180:
		g, b = c, x
	case h < 240:
		g, b = x, c
	case h < 300:
		r, b = x, c
	default:
		r, b = c, x
	}
	conv := func(v float64) uint8 { return uint8(math.Round((v + m) * 255)) }
	return conv(r), conv(g), conv(b)
}

// envNoColour and termDumb turn colour off, by the no-color.org convention
// and for terminals that cannot draw it.
const (
	envNoColour = "NO_COLOR"
	envTerm     = "TERM"
	termDumb    = "dumb"
)

// UseColour reports whether art written to f should be in colour: f is a
// terminal, NO_COLOR is unset and TERM is not dumb.
func UseColour(f *os.File) bool {
	return f != nil && term.IsTerminal(int(f.Fd())) && os.Getenv(envNoColour) == "" && os.Getenv(envTerm) != termDumb
}
