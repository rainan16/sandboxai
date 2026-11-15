package platform

import (
	"slices"
	"testing"
)

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2.0.99", "2.1.311", true},
		{"2.1.310", "2.1.311", true},
		{"2.1.311", "2.1.311", false},
		{"2.1.312", "2.1.311", false},
		{"2.10.0", "2.9.0", false},
		{"3", "2.1.311", false},
		// node: need >= 22.12
		{"22.12.0", "22.12", false},
		{"24.10.0", "22.12", false},
		{"22.11.9", "22.12", true},
		{"21.99.0", "22.12", true},
		{"abc", "22.12", true},
		// A pre-release comes before its release.
		{"2.3.0-alpha.1", "2.3.0", true},
		{"2.3.0", "2.3.0-alpha.1", false},
		{"2.3.1-beta", "2.3.0", false},
		{"2.3.0-alpha.1", "2.3.0-beta.1", true},
		{"2.3.0-alpha.9", "2.3.0-alpha.10", true},
		{"2.3.0-alpha.10", "2.3.0-alpha.9", false},
		{"2.3.0-beta.2", "2.3.0-beta.10", true},
		{"2.3.0-rc", "2.3.0-rc.1", true},
	} {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestWSLVersion(t *testing.T) {
	for rel, want := range map[string]int{
		"6.8.0-48-generic\n":                   0,
		"5.15.167.4-microsoft-standard-WSL2\n": 2,
		"5.10.16.3-microsoft-standard-WSL2\n":  2,
		"4.19.128-microsoft-standard\n":        2,
		"4.4.0-19041-Microsoft\n":              1,
		"6.6.36.3-microsoft-standard-WSL2+\n":  2,
	} {
		if got := WSLVersion(rel); got != want {
			t.Errorf("WSLVersion(%q) = %d, want %d", rel, got, want)
		}
	}
}

func TestWinDrives(t *testing.T) {
	mounts := `none /mnt/wsl tmpfs rw,relatime 0 0
C:\134 /mnt/c 9p rw,noatime,dirsync,aname=drvfs;path=C:\134;uid=1000;gid=1000,trans=fd 0 0
D:\134 /d 9p rw,noatime,aname=drvfs;path=D:\134,trans=fd 0 0
drvfsE /mnt/e\040drive virtiofs rw,relatime 0 0
X: /x drvfs rw 0 0
/dev/sdc / ext4 rw,relatime 0 0
none /tmp/.X11-unix 9p rw,aname=wslg 0 0
`
	got := WinDrives(mounts)
	want := []string{"/mnt/c", "/d", "/mnt/e drive", "/x"}
	if !slices.Equal(got, want) {
		t.Fatalf("WinDrives = %q, want %q", got, want)
	}
}
