-- Sets the expiry of a session to a lifetime from now, and keeps its index sets alive at least
-- as long. Answers 1, or 0 if the session is gone.
--
-- KEYS[1]  the key of the session
-- ARGV[1]  the prefix    ARGV[2]  the lifetime in ms
if redis.call('PEXPIRE', KEYS[1], ARGV[2]) == 0 then
  return 0
end
local ttl = tonumber(ARGV[2])
local fields = redis.call('HMGET', KEYS[1], 'u', 'i')
local function keep(kind, value)
  local set = ARGV[1] .. ':' .. kind .. ':' .. value
  local left = redis.call('PTTL', set)
  -- -2: there is no set (it expired, or the session has no index), -1: it never expires.
  if left ~= -2 and (left == -1 or left < ttl) then
    redis.call('PEXPIRE', set, ttl)
  end
end
if fields[1] then
  keep('u', fields[1])
end
if fields[2] then
  keep('i', fields[2])
end
return 1
