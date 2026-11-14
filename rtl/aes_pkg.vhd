-- aes_pkg.vhd
-- AES-128 building blocks shared by every variant of the core.
--
-- Byte order follows FIPS-197 section 3.4: a 128-bit word is a column-major
-- 4x4 byte matrix and byte 0 is the most significant byte (bits 127..120),
-- so the hex literal x"00112233..." puts 0x00 in byte 0. The Python model
-- sca/aes_ref.py uses the same convention, function for function.
--
-- The S-box is not a hand-typed table. It is computed at elaboration time
-- from its definition (inverse in GF(2^8) + affine map), which removes the
-- risk of a silent typo. Synthesis tools evaluate the function and only the
-- resulting constant ROM ends up in the netlist.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

package aes_pkg is

  constant BLOCK_BITS  : natural := 128;
  constant BLOCK_BYTES : natural := 16;
  constant NUM_ROUNDS  : natural := 10;

  subtype byte_t  is std_logic_vector(7 downto 0);
  subtype word128 is std_logic_vector(BLOCK_BITS - 1 downto 0);
  type    block_t is array (0 to BLOCK_BYTES - 1) of byte_t;
  type    sbox_t  is array (0 to 255) of byte_t;
  type    rcon_t  is array (1 to NUM_ROUNDS) of byte_t;

  -- GF(2^8) arithmetic
  function xtime  (a : byte_t) return byte_t;
  function gf_mul (a, b : byte_t) return byte_t;
  function gf_inv (a : byte_t) return byte_t;

  -- Deferred constants: their value is set in the package body, once the
  -- functions that compute them have been elaborated (VHDL forbids calling
  -- a function before its body is elaborated).
  constant SBOX : sbox_t;
  constant RCON : rcon_t;

  -- conversions between the flat 128-bit word and the byte array
  function to_block (w : word128) return block_t;
  function to_word  (b : block_t) return word128;

  -- round transformations
  function sub_bytes     (s : block_t) return block_t;
  function shift_rows    (s : block_t) return block_t;
  function mix_columns   (s : block_t) return block_t;
  function add_round_key (s, k : block_t) return block_t;

  -- one AES round; is_final skips MixColumns (round 10)
  function aes_round (s, round_key : block_t; is_final : boolean) return block_t;

  -- on-the-fly key schedule: round key r from round key r-1
  function next_round_key (k : block_t; rcon_byte : byte_t) return block_t;

end package aes_pkg;


package body aes_pkg is

  -- x^8 + x^4 + x^3 + x + 1 without the x^8 term (FIPS-197 section 4.2)
  constant REDUCTION_BYTE  : byte_t := x"1B";
  constant AFFINE_CONSTANT : byte_t := x"63";

  function xtime (a : byte_t) return byte_t is
    constant shifted : byte_t := a(6 downto 0) & '0';
  begin
    if a(7) = '1' then
      return shifted xor REDUCTION_BYTE;
    end if;
    return shifted;
  end function;

  function gf_mul (a, b : byte_t) return byte_t is
    variable acc : byte_t := (others => '0');
    variable p   : byte_t := a;
  begin
    for i in 0 to 7 loop
      if b(i) = '1' then
        acc := acc xor p;
      end if;
      p := xtime(p);
    end loop;
    return acc;
  end function;

  -- a^254 = a^-1 in GF(2^8); a = 0 maps to 0 by AES convention
  function gf_inv (a : byte_t) return byte_t is
    constant EXPONENT : natural := 254;
    variable result   : byte_t  := x"01";
    variable power    : byte_t  := a;
    variable e        : natural := EXPONENT;
  begin
    if a = x"00" then
      return x"00";
    end if;
    while e > 0 loop
      if e mod 2 = 1 then
        result := gf_mul(result, power);
      end if;
      power := gf_mul(power, power);
      e     := e / 2;
    end loop;
    return result;
  end function;

  function rotl (a : byte_t; n : natural) return byte_t is
  begin
    return std_logic_vector(rotate_left(unsigned(a), n));
  end function;

  function make_sbox return sbox_t is
    variable table : sbox_t;
    variable b     : byte_t;
  begin
    for x in 0 to 255 loop
      b        := gf_inv(std_logic_vector(to_unsigned(x, 8)));
      table(x) := b xor rotl(b, 1) xor rotl(b, 2) xor rotl(b, 3) xor rotl(b, 4)
                  xor AFFINE_CONSTANT;
    end loop;
    return table;
  end function;

  function make_rcon return rcon_t is
    variable table : rcon_t;
  begin
    table(1) := x"01";
    for r in 2 to NUM_ROUNDS loop
      table(r) := xtime(table(r - 1));
    end loop;
    return table;
  end function;

  constant SBOX : sbox_t := make_sbox;
  constant RCON : rcon_t := make_rcon;

  function to_block (w : word128) return block_t is
    variable b : block_t;
  begin
    for i in 0 to BLOCK_BYTES - 1 loop
      b(i) := w(BLOCK_BITS - 1 - 8 * i downto BLOCK_BITS - 8 - 8 * i);
    end loop;
    return b;
  end function;

  function to_word (b : block_t) return word128 is
    variable w : word128;
  begin
    for i in 0 to BLOCK_BYTES - 1 loop
      w(BLOCK_BITS - 1 - 8 * i downto BLOCK_BITS - 8 - 8 * i) := b(i);
    end loop;
    return w;
  end function;

  function sub_bytes (s : block_t) return block_t is
    variable r : block_t;
  begin
    for i in 0 to BLOCK_BYTES - 1 loop
      r(i) := SBOX(to_integer(unsigned(s(i))));
    end loop;
    return r;
  end function;

  -- row r of column c takes the old row r of column (c + r) mod 4
  function shift_rows (s : block_t) return block_t is
    variable r : block_t;
  begin
    for c in 0 to 3 loop
      for row in 0 to 3 loop
        r(row + 4 * c) := s(row + 4 * ((c + row) mod 4));
      end loop;
    end loop;
    return r;
  end function;

  function mix_columns (s : block_t) return block_t is
    variable r              : block_t;
    variable a0, a1, a2, a3 : byte_t;
  begin
    for c in 0 to 3 loop
      a0 := s(4 * c);
      a1 := s(4 * c + 1);
      a2 := s(4 * c + 2);
      a3 := s(4 * c + 3);
      -- {03}.a = xtime(a) xor a
      r(4 * c)     := xtime(a0) xor (xtime(a1) xor a1) xor a2 xor a3;
      r(4 * c + 1) := a0 xor xtime(a1) xor (xtime(a2) xor a2) xor a3;
      r(4 * c + 2) := a0 xor a1 xor xtime(a2) xor (xtime(a3) xor a3);
      r(4 * c + 3) := (xtime(a0) xor a0) xor a1 xor a2 xor xtime(a3);
    end loop;
    return r;
  end function;

  function add_round_key (s, k : block_t) return block_t is
    variable r : block_t;
  begin
    for i in 0 to BLOCK_BYTES - 1 loop
      r(i) := s(i) xor k(i);
    end loop;
    return r;
  end function;

  function aes_round (s, round_key : block_t; is_final : boolean) return block_t is
    variable t : block_t := shift_rows(sub_bytes(s));
  begin
    if not is_final then
      t := mix_columns(t);
    end if;
    return add_round_key(t, round_key);
  end function;

  -- FIPS-197 section 5.2 for one 4-word step:
  -- temp = SubWord(RotWord(w3)) xor Rcon, then w'(i) = w(i) xor w'(i-1)
  function next_round_key (k : block_t; rcon_byte : byte_t) return block_t is
    variable r    : block_t;
    variable temp : block_t;  -- only bytes 0..3 are used
  begin
    temp(0) := SBOX(to_integer(unsigned(k(13)))) xor rcon_byte;
    temp(1) := SBOX(to_integer(unsigned(k(14))));
    temp(2) := SBOX(to_integer(unsigned(k(15))));
    temp(3) := SBOX(to_integer(unsigned(k(12))));
    for word in 0 to 3 loop
      for j in 0 to 3 loop
        temp(j)          := temp(j) xor k(4 * word + j);
        r(4 * word + j)  := temp(j);
      end loop;
    end loop;
    return r;
  end function;

end package body aes_pkg;
