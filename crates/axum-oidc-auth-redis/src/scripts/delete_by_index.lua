-- Deletes the live sessions in the set of an index value, and the set. Answers how many sessions
-- it deleted. A session that goes is also taken out of its other index set. A member that is no
-- live session with this index value any more is skipped: its session expired, and the key may
-- even be in use for another session.
--
-- ARGV[1]  the prefix
-- ARGV[2]  "u" for a subject index value, "i" for a sid index value
-- ARGV[3]  the index value
local mine = 1
local other = 2
local other_kind = 'i'
if ARGV[2] == 'i' then
  mine = 2
  other = 1
  other_kind = 'u'
end
local set = ARGV[1] .. ':' .. ARGV[2] .. ':' .. ARGV[3]
local deleted = 0
for _, id in ipairs(redis.call('SMEMBERS', set)) do
  local key = ARGV[1] .. ':s:' .. id
  local fields = redis.call('HMGET', key, 'u', 'i')
  if fields[mine] == ARGV[3] then
    if fields[other] then
      redis.call('SREM', ARGV[1] .. ':' .. other_kind .. ':' .. fields[other], id)
    end
    redis.call('DEL', key)
    deleted = deleted + 1
  end
end
redis.call('DEL', set)
return deleted
