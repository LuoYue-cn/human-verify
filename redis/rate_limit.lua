-- Atomic fixed-window counter with TTL for Redis (Cluster-safe: single key).
-- KEYS[1]: rate-limit bucket key (include {scope} hash tag if grouping is desired)
-- ARGV[1]: limit (integer > 0)
-- ARGV[2]: window_ms (integer > 0)
-- ARGV[3]: cost (integer >= 0; 0 peeks without incrementing)
-- Returns: { allowed (0|1), current_count, ttl_ms }

local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])

local current = tonumber(redis.call("GET", key) or "0")
local ttl = redis.call("PTTL", key)

if ttl < 0 then
  current = 0
  ttl = window_ms
end

if cost == 0 then
  if current >= limit then
    return { 0, current, ttl }
  end
  return { 1, current, ttl }
end

if current + cost > limit then
  return { 0, current, ttl }
end

local updated = redis.call("INCRBY", key, cost)
if updated == cost then
  redis.call("PEXPIRE", key, window_ms)
  ttl = window_ms
else
  ttl = redis.call("PTTL", key)
  if ttl < 0 then
    redis.call("PEXPIRE", key, window_ms)
    ttl = window_ms
  end
end

return { 1, updated, ttl }
