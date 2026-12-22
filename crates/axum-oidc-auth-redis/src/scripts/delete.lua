-- Deletes a session, and takes it out of the sets of its index values. Answers 1.
--
-- KEYS[1]  the key of the session
-- ARGV[1]  the prefix    ARGV[2]  the id of the session
local fields = redis.call('HMGET', KEYS[1], 'u', 'i')
if fields[1] then
  redis.call('SREM', ARGV[1] .. ':u:' .. fields[1], ARGV[2])
end
if fields[2] then
  redis.call('SREM', ARGV[1] .. ':i:' .. fields[2], ARGV[2])
end
redis.call('DEL', KEYS[1])
return 1
