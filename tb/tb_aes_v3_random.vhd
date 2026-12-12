-- tb_aes_v3_random.vhd
-- Functional test of the V3 core (domain-oriented masking).
--
-- Reads the same "key plaintext ciphertext" file as tb_aes_random (expected
-- values from pyca/cryptography), first MAX_BLOCKS lines. For every block, with a random initial
-- mask and fresh random bits in every round cycle (ieee.math_real.uniform):
--   * the ciphertext must be right, whatever the masks;
--   * the latency must be 61 cycles (1 load + 10 rounds x 6);
--   * the ciphertext port must stay at zero while busy.
-- With INJECT_FAULT the bench expects 60 cycles instead of 61: the run must
-- fail, which proves that the latency check can fail.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use ieee.math_real.all;
use std.textio.all;
use std.env.all;
use work.tb_aes_util_pkg.all;

entity tb_aes_v3_random is
  generic (
    VECTOR_FILE  : string  := "random_vectors.txt";
    MAX_BLOCKS   : natural := 300;      -- the masked core is slow to simulate
    INJECT_FAULT : boolean := false);
end entity tb_aes_v3_random;

architecture sim of tb_aes_v3_random is

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_mask   : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_round  : std_logic_vector(575 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v3
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd_mask => rnd_mask, rnd_round => rnd_round,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    constant ZERO     : std_logic_vector(127 downto 0) := (others => '0');
    file     vectors  : text;
    variable status   : file_open_status;
    variable l        : line;
    variable good     : boolean;
    variable k, p, c  : std_logic_vector(127 downto 0);
    variable m        : std_logic_vector(127 downto 0);
    variable r        : std_logic_vector(575 downto 0);
    variable u        : real;
    variable s1, s2   : positive := 7;
    variable n        : natural;
    variable leaked   : boolean;
    variable line_no  : natural := 0;
    variable errors   : natural := 0;
    variable checks   : natural := 0;
    variable expected_latency : natural := 61;
  begin
    if INJECT_FAULT then
      expected_latency := 60;
    end if;
    file_open(status, vectors, VECTOR_FILE, read_mode);
    assert status = open_ok
      report "ECHEC cannot open vector file " & VECTOR_FILE severity failure;

    wait for 3 * CLK_PERIOD;
    wait until falling_edge(clk);
    rst <= '0';

    while not endfile(vectors) and line_no < MAX_BLOCKS loop
      readline(vectors, l);
      line_no := line_no + 1;
      hread(l, k, good);
      if good then hread(l, p, good); end if;
      if good then hread(l, c, good); end if;
      assert good
        report "ECHEC malformed line " & natural'image(line_no) severity failure;

      for i in m'range loop
        uniform(s1, s2, u);
        m(i) := '1' when u < 0.5 else '0';
      end loop;

      wait until falling_edge(clk);
      key       <= k;
      plaintext <= p;
      rnd_mask  <= m;
      start     <= '1';
      n := 0;
      leaked := false;
      loop
        -- fresh round randomness before every rising edge
        for i in r'range loop
          uniform(s1, s2, u);
          r(i) := '1' when u < 0.5 else '0';
        end loop;
        wait until falling_edge(clk);
        start     <= '0';
        rnd_round <= r;
        n := n + 1;
        exit when done = '1';
        if ciphertext /= ZERO then
          leaked := true;
        end if;
        assert n < TIMEOUT_CYCLES
          report "ECHEC timeout: done never went high" severity failure;
      end loop;

      check_word("ligne " & natural'image(line_no) & " chiffre", ciphertext, c, errors);
      check_natural("ligne " & natural'image(line_no) & " latence", n,
                    expected_latency, errors);
      if leaked then
        report "ECHEC ligne " & natural'image(line_no)
               & " sortie: obtenu un chiffre non nul pendant busy, attendu zero" severity error;
        errors := errors + 1;
      end if;
      checks := checks + 3;
    end loop;
    file_close(vectors);

    assert line_no > 0 report "ECHEC vector file is empty" severity failure;
    report "tb_aes_v3_random: " & natural'image(line_no) & " blocks simulated";
    end_of_test("tb_aes_v3_random", checks, errors);
    sim_done <= true;
    finish;
  end process;

end architecture sim;
