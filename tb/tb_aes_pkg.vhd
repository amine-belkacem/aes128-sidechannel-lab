-- tb_aes_pkg.vhd
-- Unit test of the package functions that do not need a clock:
--   * the 256 S-box entries against the table written by the Python model
--     (the two are computed independently, from the definition);
--   * Rcon, xtime and gf_mul against FIPS-197 worked examples;
--   * ShiftRows on an index pattern and MixColumns on a known column.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.textio.all;
use std.env.all;
use work.aes_pkg.all;
use work.tb_aes_util_pkg.all;

entity tb_aes_pkg is
  generic (SBOX_FILE : string := "sbox.txt");
end entity tb_aes_pkg;

architecture sim of tb_aes_pkg is
begin

  test : process
    file     table     : text;
    variable status    : file_open_status;
    variable l         : line;
    variable good      : boolean;
    variable expected  : byte_t;
    variable s, r      : block_t;
    variable errors    : natural := 0;
    variable checks    : natural := 0;
    type byte_list_t is array (1 to NUM_ROUNDS) of byte_t;
    -- successive xtime of 01, with 80 -> 100 xor 11b = 1b and 1b -> 36
    constant RCON_EXPECTED : byte_list_t :=
      (x"01", x"02", x"04", x"08", x"10", x"20", x"40", x"80", x"1B", x"36");
  begin
    -- S-box, entry by entry
    file_open(status, table, SBOX_FILE, read_mode);
    assert status = open_ok
      report "ECHEC cannot open " & SBOX_FILE severity failure;
    for x in 0 to 255 loop
      readline(table, l);
      hread(l, expected, good);
      assert good report "ECHEC malformed S-box line" severity failure;
      check_word("S(" & to_hstring(std_logic_vector(to_unsigned(x, 8))) & ")",
                 SBOX(x), expected, errors);
      checks := checks + 1;
    end loop;
    file_close(table);

    -- Rcon
    for i in 1 to NUM_ROUNDS loop
      check_word("Rcon(" & integer'image(i) & ")", RCON(i), RCON_EXPECTED(i), errors);
      checks := checks + 1;
    end loop;

    -- FIPS-197 section 4.2: {57}*{83} = {c1}, xtime({57}) = {ae}, xtime({ae}) = {47}
    check_word("57*83", gf_mul(x"57", x"83"), x"C1", errors);
    check_word("xtime(57)", xtime(x"57"), x"AE", errors);
    check_word("xtime(ae)", xtime(x"AE"), x"47", errors);
    checks := checks + 3;

    -- ShiftRows on s(i) = i: expected 00 05 0a 0f 04 09 0e 03 08 0d 02 07 0c 01 06 0b
    for i in 0 to 15 loop
      s(i) := std_logic_vector(to_unsigned(i, 8));
    end loop;
    check_word("ShiftRows", to_word(shift_rows(s)),
               x"00050a0f04090e03080d02070c01060b", errors);
    checks := checks + 1;

    -- MixColumns on column db 13 53 45 (repeated) -> 8e 4d a1 bc
    for c in 0 to 3 loop
      s(4 * c) := x"DB"; s(4 * c + 1) := x"13"; s(4 * c + 2) := x"53"; s(4 * c + 3) := x"45";
    end loop;
    r := mix_columns(s);
    check_word("MixColumns", to_word(r), x"8e4da1bc8e4da1bc8e4da1bc8e4da1bc", errors);
    checks := checks + 1;

    end_of_test("tb_aes_pkg", checks, errors);
    finish;
  end process;

end architecture sim;
