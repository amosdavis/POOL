package steps

import (
	"fmt"
	"strings"
	"testing"
)

func TestBraceChars2(t *testing.T) {
	closing := "}\n"
	fmt.Printf("codes=%v trim=%q eq=%v\n", codeSlice(closing), strings.TrimRight(closing, " \t"),
		strings.TrimRight(closing, " \t") == "}")
	fmt.Printf("crlf-trailing=%q\n", strings.TrimRight("}\r\n", " \t"))
	src, err := repoReadFile("windows", "driver/pool_km_main.c")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	off := 10247 + 45
	c2 := s[off+832 : off+832+2]
	fmt.Printf("real=%q codes=%v trim=%q\n", c2, codeSlice(c2), strings.TrimRight(c2, " \t"))
}

func codeSlice(s string) []int {
	o := []int{}
	for _, r := range s {
		o = append(o, int(r))
	}
	return o
}