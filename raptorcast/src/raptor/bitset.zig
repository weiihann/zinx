const stdx = @import("stdx");
const assert = stdx.assert;

pub fn words_for_bits(bits: u32) u16 {
    assert(bits > 0);
    const words: u32 = (bits + 63) / 64;
    assert(words > 0);
    assert(words <= 65535);
    return @intCast(words);
}

pub fn test_bit(words: []const u64, bit_index: u16) bool {
    const word_idx: u16 = bit_index >> 6;
    const shift: u6 = @truncate(bit_index);
    assert(word_idx < words.len);
    const result = ((words[word_idx] >> shift) & 1) != 0;
    assert(result == ((words[word_idx] & (@as(u64, 1) << shift)) != 0));
    return result;
}

pub fn set_bit(words: []u64, bit_index: u16) void {
    const word_idx: u16 = bit_index >> 6;
    const shift: u6 = @truncate(bit_index);
    assert(word_idx < words.len);
    words[word_idx] |= @as(u64, 1) << shift;
    assert(test_bit(words, bit_index));
}

pub fn clear_bit(words: []u64, bit_index: u16) void {
    const word_idx: u16 = bit_index >> 6;
    const shift: u6 = @truncate(bit_index);
    assert(word_idx < words.len);
    words[word_idx] &= ~(@as(u64, 1) << shift);
    assert(!test_bit(words, bit_index));
}

/// Toggle `bit_index` in `words` and return the new bit value (`true` if now set).
pub fn toggle_bit(words: []u64, bit_index: u16) bool {
    const word_idx: u16 = bit_index >> 6;
    const shift: u6 = @truncate(bit_index);
    assert(word_idx < words.len);
    const mask: u64 = @as(u64, 1) << shift;
    words[word_idx] ^= mask;
    const is_set = (words[word_idx] & mask) != 0;
    assert(is_set == test_bit(words, bit_index));
    return is_set;
}

pub fn first_set_bit(words: []const u64) ?u16 {
    assert(words.len > 0);
    assert(words.len <= 1024);
    var w: u16 = 0;
    const count: u16 = @intCast(words.len);
    while (w < count) : (w += 1) {
        const word = words[w];
        if (word != 0) {
            const bit: u16 = (w << 6) + @as(u16, @ctz(word));
            assert(test_bit(words, bit));
            return bit;
        }
    }
    return null;
}

pub fn first_set_bit_and(words_a: []const u64, words_b: []const u64) ?u16 {
    assert(words_a.len == words_b.len);
    assert(words_a.len > 0);
    var w: u16 = 0;
    const count: u16 = @intCast(words_a.len);
    while (w < count) : (w += 1) {
        const word = words_a[w] & words_b[w];
        if (word != 0) {
            const bit: u16 = (w << 6) + @as(u16, @ctz(word));
            assert(test_bit(words_a, bit));
            assert(test_bit(words_b, bit));
            return bit;
        }
    }
    return null;
}

pub fn popcount_words(words: []const u64) u16 {
    assert(words.len > 0);
    assert(words.len <= 1024);
    var total: u32 = 0;
    var w: u16 = 0;
    const count: u16 = @intCast(words.len);
    while (w < count) : (w += 1) {
        total += @popCount(words[w]);
    }
    assert(total <= 65535);
    return @intCast(total);
}

pub fn or_words(dst: []u64, src: []const u64) void {
    assert(dst.len == src.len);
    assert(dst.len > 0);
    var w: u16 = 0;
    const count: u16 = @intCast(dst.len);
    while (w < count) : (w += 1) {
        dst[w] |= src[w];
    }
}
