-- aes_masked_pkg.vhd
-- Field arithmetic for the masked S-box of core V2 (see sca/masking.py for
-- the derivation; both files must describe the same circuit bit for bit).
--
-- GF(2^4) = GF(2)[y]/(y^4 + y + 1). GF(2^8) is built as GF(2^4)[x]/(x^2 +
-- x + LAMBDA), a byte hi & lo standing for hi*x + lo. TO_TOWER maps an AES
-- byte into that composite field; OUT_MAP maps a composite-field byte back
-- and applies the linear part of the AES affine transform in the same step.
-- The matrices are given row by row, row 7 first; bit i of a row is the
-- coefficient of input bit i. tests/test_masking.py recomputes them in
-- Python and compares them with the constants below.

library ieee;
use ieee.std_logic_1164.all;

package aes_masked_pkg is

  subtype nibble_t is std_logic_vector(3 downto 0);
  subtype byte8_t  is std_logic_vector(7 downto 0);
  type    mat8_t   is array (7 downto 0) of byte8_t;

  constant LAMBDA   : nibble_t := x"8";
  constant TO_TOWER : mat8_t := (x"A0", x"AC", x"D2", x"70", x"18", x"FC", x"04", x"A1");
  constant OUT_MAP  : mat8_t := (x"06", x"D0", x"EE", x"3B", x"25", x"69", x"3F", x"45");
  -- inverse of TO_TOWER, for the ciphertext of core V3 (state kept in the tower basis)
  constant FROM_TOWER : mat8_t := (x"D4", x"8E", x"54", x"CA", x"C2", x"02", x"B0", x"81");
  constant AFFINE_C : byte8_t := x"63";

  function gf16_mul (a, b : nibble_t) return nibble_t;
  function gf16_sq  (a : nibble_t) return nibble_t;
  function lin_map  (m : mat8_t; v : byte8_t) return byte8_t;

end package aes_masked_pkg;


package body aes_masked_pkg is

  function gf16_mul (a, b : nibble_t) return nibble_t is
    variable acc : nibble_t := (others => '0');
    variable p   : nibble_t := a;
  begin
    for i in 0 to 3 loop
      if b(i) = '1' then
        acc := acc xor p;
      end if;
      -- p := p * y mod (y^4 + y + 1)
      if p(3) = '1' then
        p := (p(2 downto 0) & '0') xor "0011";
      else
        p := p(2 downto 0) & '0';
      end if;
    end loop;
    return acc;
  end function;

  function gf16_sq (a : nibble_t) return nibble_t is
  begin
    return gf16_mul(a, a);
  end function;

  function lin_map (m : mat8_t; v : byte8_t) return byte8_t is
    variable o : byte8_t;
    variable b : std_logic;
  begin
    for j in 7 downto 0 loop
      b := '0';
      for i in 0 to 7 loop
        b := b xor (m(j)(i) and v(i));
      end loop;
      o(j) := b;
    end loop;
    return o;
  end function;

end package body aes_masked_pkg;
