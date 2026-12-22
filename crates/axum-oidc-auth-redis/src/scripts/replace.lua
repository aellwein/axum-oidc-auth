-- Replaces the data of a session if its version is the expected one, and keeps the expiry.
-- Answers {0} if the session is gone, {1} if the version is another, {2, version} if it
-- replaced the data, with the new version.
--
-- KEYS[1]  the key of the session
-- ARGV[1]  the expected version, as a decimal text    ARGV[2]  the data
local version = redis.call('HGET', KEYS[1], 'v')
if not version then
  return {0}
end
-- The versions are compared as text, so a large version is exact.
if version ~= ARGV[1] then
  return {1}
end
redis.call('HSET', KEYS[1], 'd', ARGV[2])
return {2, redis.call('HINCRBY', KEYS[1], 'v', 1)}
