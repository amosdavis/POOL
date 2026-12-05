package steps

import (
	"fmt"
	"strings"
	"testing"
)

func TestWhyNoDef(t *testing.T) {
	src, err := repoReadFile("windows", "driver/pool_km_main.c")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	fn := "PoolDriverUnload"
	needle := fn + "("
	i := 0
	for ; ; {
		j := strings.Index(s[i:], needle)
		if j < 0 {
			break
		}
		i += j
		ls := strings.LastIndex(s[:i], "\n") + 1
		open := strings.Index(s[i:], "\n{")
		isHead := isDefHead(s[ls:i])
		bounded := open >= 0 && open <= 512
		contig := false
		if bounded {
			head := s[i : i+open]
			trimmed := strings.TrimRight(head[1:], " \t")
			contig = trimmed != "" && trimmed[len(trimmed)-1] == ')'
		}
		fmt.Printf("at=%-6d ls=%-6d isHead=%-5v open=%-6d bounded=%-5v contig=%v head=%q\n",
			i, ls, isHead, open, bounded, contig, s[ls:i+open+2])
		i += len(needle)
	}
}