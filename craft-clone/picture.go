package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"strings"
)

// screenshot runs the rest of the command line and saves what it printed as a
// PNG. certctl has no window, so this picture is its terminal output drawn with
// the small built-in font below.
func screenshot(path string, args []string, stdin io.Reader) (int, error) {
	if path == "" {
		return 1, errors.New("flag --screenshot needs a file name")
	}
	var text bytes.Buffer
	text.WriteString("$ " + strings.Join(append([]string{"certctl"}, args...), " ") + "\n\n")
	code := run(args, stdin, &text, &text)

	var file bytes.Buffer
	if err := png.Encode(&file, drawText(text.String())); err != nil {
		return 1, err
	}
	if err := os.WriteFile(path, file.Bytes(), 0o644); err != nil {
		return 1, err
	}
	return code, nil
}

const (
	pixel      = 2 // size of one font dot
	cellWidth  = 6 * pixel
	cellHeight = 12 * pixel
	margin     = 24
)

func drawText(text string) image.Image {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	columns := 80
	for _, line := range lines {
		columns = max(columns, len([]rune(line)))
	}
	background := color.RGBA{0x16, 0x1b, 0x22, 0xff}
	ink := color.RGBA{0xe6, 0xed, 0xf3, 0xff}
	accent := color.RGBA{0x7e, 0xe7, 0x87, 0xff}

	width := 2*margin + columns*cellWidth
	height := 2*margin + max(len(lines), 24)*cellHeight
	img := image.NewPaletted(image.Rect(0, 0, width, height), color.Palette{background, ink, accent})
	for y, line := range lines {
		shade := uint8(1)
		if y == 0 {
			shade = 2
		}
		for x, r := range []rune(line) {
			drawGlyph(img, margin+x*cellWidth, margin+y*cellHeight, r, shade)
		}
	}
	return img
}

func drawGlyph(img *image.Paletted, left, top int, r rune, shade uint8) {
	rows := []byte{0x1f, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1f} // box for anything unknown
	if r >= ' ' && int(r-' ') < len(font) {
		rows = []byte(font[r-' '])
	}
	for y, bits := range rows {
		for x := range 5 {
			if bits&(0x10>>x) == 0 {
				continue
			}
			for dy := range pixel {
				for dx := range pixel {
					img.SetColorIndex(left+x*pixel+dx, top+y*pixel+dy, shade)
				}
			}
		}
	}
}

// font holds the ASCII characters from space to "~". Each byte is one row of
// five dots, the highest bit on the left; rows eight and nine hang below the
// baseline.
var font = [...]string{
	"",                                     // space
	"\x04\x04\x04\x04\x04\x00\x04",         // !
	"\x0a\x0a",                             // "
	"\x0a\x0a\x1f\x0a\x1f\x0a\x0a",         // #
	"\x04\x0f\x14\x0e\x05\x1e\x04",         // $
	"\x18\x19\x02\x04\x08\x13\x03",         // %
	"\x0c\x12\x14\x08\x15\x12\x0d",         // &
	"\x04\x04",                             // '
	"\x02\x04\x08\x08\x08\x04\x02",         // (
	"\x08\x04\x02\x02\x02\x04\x08",         // )
	"\x00\x04\x15\x0e\x15\x04",             // *
	"\x00\x04\x04\x1f\x04\x04",             // +
	"\x00\x00\x00\x00\x00\x0c\x04\x08",     // ,
	"\x00\x00\x00\x1f",                     // -
	"\x00\x00\x00\x00\x00\x0c\x0c",         // .
	"\x00\x01\x02\x04\x08\x10",             // /
	"\x0e\x11\x13\x15\x19\x11\x0e",         // 0
	"\x04\x0c\x04\x04\x04\x04\x0e",         // 1
	"\x0e\x11\x01\x02\x04\x08\x1f",         // 2
	"\x1f\x02\x04\x02\x01\x11\x0e",         // 3
	"\x02\x06\x0a\x12\x1f\x02\x02",         // 4
	"\x1f\x10\x1e\x01\x01\x11\x0e",         // 5
	"\x06\x08\x10\x1e\x11\x11\x0e",         // 6
	"\x1f\x01\x02\x04\x08\x08\x08",         // 7
	"\x0e\x11\x11\x0e\x11\x11\x0e",         // 8
	"\x0e\x11\x11\x0f\x01\x02\x0c",         // 9
	"\x00\x0c\x0c\x00\x0c\x0c",             // :
	"\x00\x0c\x0c\x00\x0c\x04\x08",         // ;
	"\x02\x04\x08\x10\x08\x04\x02",         // <
	"\x00\x00\x1f\x00\x1f",                 // =
	"\x08\x04\x02\x01\x02\x04\x08",         // >
	"\x0e\x11\x01\x02\x04\x00\x04",         // ?
	"\x0e\x11\x17\x15\x17\x10\x0e",         // @
	"\x0e\x11\x11\x1f\x11\x11\x11",         // A
	"\x1e\x11\x11\x1e\x11\x11\x1e",         // B
	"\x0e\x11\x10\x10\x10\x11\x0e",         // C
	"\x1e\x11\x11\x11\x11\x11\x1e",         // D
	"\x1f\x10\x10\x1e\x10\x10\x1f",         // E
	"\x1f\x10\x10\x1e\x10\x10\x10",         // F
	"\x0e\x11\x10\x17\x11\x11\x0f",         // G
	"\x11\x11\x11\x1f\x11\x11\x11",         // H
	"\x0e\x04\x04\x04\x04\x04\x0e",         // I
	"\x07\x02\x02\x02\x02\x12\x0c",         // J
	"\x11\x12\x14\x18\x14\x12\x11",         // K
	"\x10\x10\x10\x10\x10\x10\x1f",         // L
	"\x11\x1b\x15\x15\x11\x11\x11",         // M
	"\x11\x19\x15\x13\x11\x11\x11",         // N
	"\x0e\x11\x11\x11\x11\x11\x0e",         // O
	"\x1e\x11\x11\x1e\x10\x10\x10",         // P
	"\x0e\x11\x11\x11\x15\x12\x0d",         // Q
	"\x1e\x11\x11\x1e\x14\x12\x11",         // R
	"\x0f\x10\x10\x0e\x01\x01\x1e",         // S
	"\x1f\x04\x04\x04\x04\x04\x04",         // T
	"\x11\x11\x11\x11\x11\x11\x0e",         // U
	"\x11\x11\x11\x11\x11\x0a\x04",         // V
	"\x11\x11\x11\x15\x15\x1b\x11",         // W
	"\x11\x11\x0a\x04\x0a\x11\x11",         // X
	"\x11\x11\x0a\x04\x04\x04\x04",         // Y
	"\x1f\x01\x02\x04\x08\x10\x1f",         // Z
	"\x0e\x08\x08\x08\x08\x08\x0e",         // [
	"\x00\x10\x08\x04\x02\x01",             // \
	"\x0e\x02\x02\x02\x02\x02\x0e",         // ]
	"\x04\x0a\x11",                         // ^
	"\x00\x00\x00\x00\x00\x00\x1f",         // _
	"\x08\x04",                             // `
	"\x00\x00\x0e\x01\x0f\x11\x0f",         // a
	"\x10\x10\x1e\x11\x11\x11\x1e",         // b
	"\x00\x00\x0f\x10\x10\x10\x0f",         // c
	"\x01\x01\x0f\x11\x11\x11\x0f",         // d
	"\x00\x00\x0e\x11\x1f\x10\x0e",         // e
	"\x06\x08\x1e\x08\x08\x08\x08",         // f
	"\x00\x00\x0f\x11\x11\x11\x0f\x01\x0e", // g
	"\x10\x10\x1e\x11\x11\x11\x11",         // h
	"\x04\x00\x0c\x04\x04\x04\x0e",         // i
	"\x02\x00\x06\x02\x02\x02\x02\x12\x0c", // j
	"\x10\x10\x12\x14\x18\x14\x12",         // k
	"\x0c\x04\x04\x04\x04\x04\x0e",         // l
	"\x00\x00\x1a\x15\x15\x15\x15",         // m
	"\x00\x00\x1e\x11\x11\x11\x11",         // n
	"\x00\x00\x0e\x11\x11\x11\x0e",         // o
	"\x00\x00\x1e\x11\x11\x11\x1e\x10\x10", // p
	"\x00\x00\x0f\x11\x11\x11\x0f\x01\x01", // q
	"\x00\x00\x17\x18\x10\x10\x10",         // r
	"\x00\x00\x0f\x10\x0e\x01\x1e",         // s
	"\x08\x08\x1e\x08\x08\x08\x06",         // t
	"\x00\x00\x11\x11\x11\x11\x0f",         // u
	"\x00\x00\x11\x11\x11\x0a\x04",         // v
	"\x00\x00\x11\x15\x15\x15\x0a",         // w
	"\x00\x00\x11\x0a\x04\x0a\x11",         // x
	"\x00\x00\x11\x11\x11\x11\x0f\x01\x0e", // y
	"\x00\x00\x1f\x02\x04\x08\x1f",         // z
	"\x02\x04\x04\x08\x04\x04\x02",         // {
	"\x04\x04\x04\x04\x04\x04\x04",         // |
	"\x08\x04\x04\x02\x04\x04\x08",         // }
	"\x00\x00\x08\x15\x02",                 // ~
}
