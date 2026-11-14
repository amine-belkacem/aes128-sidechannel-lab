-- tb_aes_kat.vhd
-- Known-answer tests of aes128_core against NIST documents, back to back:
--   FIPS-197 appendix C.1 and appendix B, SP 800-38A F.1.1 (4 ECB blocks).
-- Also checks the 11-cycle latency and that start is ignored while busy.
--
-- INJECT_FAULT = true flips one bit of the first expected ciphertext. The
-- test must then FAIL: this proves the checker can actually catch an error
-- (run by scripts/run_hdl_tests.py --inject-fault and in CI).

library ieee;
use ieee.std_logic_1164.all;
use std.env.all;
use work.tb_aes_util_pkg.all;

entity tb_aes_kat is
  generic (INJECT_FAULT : boolean := false);
end entity tb_aes_kat;

architecture sim of tb_aes_kat is

  constant EXPECTED_LATENCY : natural := 11;  -- 1 load cycle + 10 rounds

  type vector_t is record
    key, pt, ct : std_logic_vector(127 downto 0);
  end record;
  type vector_array_t is array (natural range <>) of vector_t;

  constant VECTORS : vector_array_t := (
    -- FIPS-197 appendix C.1
    (x"000102030405060708090a0b0c0d0e0f", x"00112233445566778899aabbccddeeff",
     x"69c4e0d86a7b0430d8cdb78070b4c55a"),
    -- FIPS-197 appendix B
    (x"2b7e151628aed2a6abf7158809cf4f3c", x"3243f6a8885a308d313198a2e0370734",
     x"3925841d02dc09fbdc118597196a0b32"),
    -- NIST SP 800-38A F.1.1, ECB-AES128, blocks 1 to 4
    (x"2b7e151628aed2a6abf7158809cf4f3c", x"6bc1bee22e409f96e93d7e117393172a",
     x"3ad77bb40d7a3660a89ecaf32466ef97"),
    (x"2b7e151628aed2a6abf7158809cf4f3c", x"ae2d8a571e03ac9c9eb76fac45af8e51",
     x"f5d3d58503b9699de785895a96fdbaaf"),
    (x"2b7e151628aed2a6abf7158809cf4f3c", x"30c81c46a35ce411e5fbc1191a0a52ef",
     x"43b1cd7f598ece23881b00e3ed030688"),
    (x"2b7e151628aed2a6abf7158809cf4f3c", x"f69f2445df4f9b17ad2b417be66c3710",
     x"7b0c785e27e8ad3f8223207104725dd4"));

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, ciphertext => ciphertext,
              busy => busy, done => done);

  stimulus : process
    variable ct       : std_logic_vector(127 downto 0);
    variable expected : std_logic_vector(127 downto 0);
    variable cycles   : natural;
    variable errors   : natural := 0;
    variable checks   : natural := 0;
  begin
    wait for 3 * CLK_PERIOD;
    wait until falling_edge(clk);
    rst <= '0';

    -- 1) NIST vectors, back to back
    for i in VECTORS'range loop
      expected := VECTORS(i).ct;
      if INJECT_FAULT and i = 0 then
        expected(0) := not expected(0);
      end if;
      encrypt_block(clk, start, key, plaintext, ciphertext, done,
                    VECTORS(i).key, VECTORS(i).pt, ct, cycles);
      check_word("vecteur " & integer'image(i) & " chiffre", ct, expected, errors);
      check_natural("vecteur " & integer'image(i) & " latence", cycles,
                    EXPECTED_LATENCY, errors);
      checks := checks + 2;
    end loop;

    -- 2) start pulses while busy must be ignored: launch C.1, then keep
    --    start high with other data during the whole computation
    wait until falling_edge(clk);
    key       <= VECTORS(0).key;
    plaintext <= VECTORS(0).pt;
    start     <= '1';
    wait until falling_edge(clk);
    key       <= (others => '1');
    plaintext <= (others => '1');           -- start stays '1'
    cycles := 1;
    while done /= '1' loop
      wait until falling_edge(clk);
      cycles := cycles + 1;
    end loop;
    start <= '0';
    check_word("start pendant busy, chiffre", ciphertext, VECTORS(0).ct, errors);
    check_natural("start pendant busy, latence", cycles, EXPECTED_LATENCY, errors);
    checks := checks + 2;

    -- 3) the ciphertext must stay valid after done falls
    wait until falling_edge(clk);
    check_word("chiffre stable apres done", ciphertext, VECTORS(0).ct, errors);
    checks := checks + 1;

    end_of_test("tb_aes_kat", checks, errors);
    sim_done <= true;
    finish;
  end process;

end architecture sim;
