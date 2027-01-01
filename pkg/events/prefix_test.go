package events

import (
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		reader, err := New(client, "ns", true)
		require.NoError(t, err)
		defer reader.Close()
		writer, err := New(client, "ns", false)
		require.NoError(t, err)
		defer writer.Close()
		var hints <-chan Hint
		require.Eventually(t, func() bool {
			var cancel func()
			hints, cancel, err = reader.Subscribe("alice", 1, []string{Queries})
			if err == nil {
				t.Cleanup(cancel)
			}
			return err == nil
		}, 3*time.Second, 10*time.Millisecond)
		want := Hint{EnvironmentID: 1, Topic: Queries, Name: "q"}
		writer.Publish(want)
		select {
		case got := <-hints:
			require.Equal(t, want, got)
		case <-time.After(3 * time.Second):
			t.Fatal("hint not delivered")
		}
	})
}
