-- Creates a session. Answers 1, or 0 if a session with the key exists.
--
-- KEYS[1]  the key of the session
-- ARGV[1]  the prefix            ARGV[2]  the data
-- ARGV[3]  the lifetime in ms    ARGV[4]  the id of the session, for the index sets
-- ARGV[5]  "1" if there is a subject index value, else "0",  ARGV[6]  the subject index value
-- ARGV[7]  "1" if there is a sid index value, else "0",      ARGV[8]  the sid index value
if redis.call('EXISTS', KEYS[1]) == 1 then
  return 0
end
local ttl = tonumber(ARGV[3])
redis.call('HSET', KEYS[1], 'd', ARGV[2], 'v', '1')
if ARGV[5] == '1' then
  redis.call('HSET', KEYS[1], 'u', ARGV[6])
end
if ARGV[7] == '1' then
  redis.call('HSET', KEYS[1], 'i', ARGV[8])
end
redis.call('PEXPIRE', KEYS[1], ttl)

-- Adds the session to the set of an index value, and keeps the set alive as long as the session.
local function index(kind, value)
  local set = ARGV[1] .. ':' .. kind .. ':' .. value
  redis.call('SADD', set, ARGV[4])
  local left = redis.call('PTTL', set)
  if left == -1 or left < ttl then
    redis.call('PEXPIRE', set, ttl)
  end
end
if ARGV[5] == '1' then
  index('u', ARGV[6])
end
if ARGV[7] == '1' then
  index('i', ARGV[8])
end
return 1
