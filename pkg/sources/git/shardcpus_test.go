package git

// Two-core runners cap the shard count at one, and every sharded-rendering
// test would then compare the single stream with itself.
func init() {
	nativeShardCPUs = func() int { return 8 }
}
