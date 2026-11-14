-- tb_aes_random.vhd
-- Random-vector test: reads "key plaintext ciphertext" lines (32 hex digits
-- each) written by scripts/gen_vectors.py, where the expected ciphertext
-- comes from pyca/cryptography, an implementation independent of mine.

library ieee;
use ieee.std_logic_1164.all;
use std.textio.all;
use std.env.all;
use work.tb_aes_util_pkg.all;

entity tb_aes_random is
  generic (VECTOR_FILE : string := "random_vectors.txt");
end entity tb_aes_random;

architecture sim of tb_aes_random is

  constant EXPECTED_LATENCY : natural := 11;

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
    file     vectors     : text;
    variable status      : file_open_status;
    variable l           : line;
    variable good        : boolean;
    variable k, p, c, ct : std_logic_vector(127 downto 0);
    variable cycles      : natural;
    variable line_no     : natural := 0;
    variable errors      : natural := 0;
    variable checks      : natural := 0;
  begin
    file_open(status, vectors, VECTOR_FILE, read_mode);
    assert status = open_ok
      report "ECHEC cannot open vector file " & VECTOR_FILE severity failure;

    wait for 3 * CLK_PERIOD;
    wait until falling_edge(clk);
    rst <= '0';

    while not endfile(vectors) loop
      readline(vectors, l);
      line_no := line_no + 1;
      hread(l, k, good);
      if good then hread(l, p, good); end if;
      if good then hread(l, c, good); end if;
      assert good
        report "ECHEC malformed line " & natural'image(line_no) severity failure;

      encrypt_block(clk, start, key, plaintext, ciphertext, done, k, p, ct, cycles);
      check_word("ligne " & natural'image(line_no) & " chiffre", ct, c, errors);
      check_natural("ligne " & natural'image(line_no) & " latence", cycles,
                    EXPECTED_LATENCY, errors);
      checks := checks + 2;
    end loop;
    file_close(vectors);

    assert line_no > 0 report "ECHEC vector file is empty" severity failure;
    report "tb_aes_random: " & natural'image(line_no) & " blocks simulated";
    end_of_test("tb_aes_random", checks, errors);
    sim_done <= true;
    finish;
  end process;

end architecture sim;
