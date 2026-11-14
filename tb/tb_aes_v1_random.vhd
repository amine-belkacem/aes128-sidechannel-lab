-- tb_aes_v1_random.vhd
-- Functional test of the V1 core (random dummy rounds), for one value of D.
--
-- Reads the same "key plaintext ciphertext" file as tb_aes_random (expected
-- values from pyca/cryptography). For every block:
--   * the ciphertext must be right, whatever the random bits;
--   * the latency must be exactly D + 12 cycles (constant, so it does not
--     reveal the delay);
--   * the ciphertext port must stay at zero while busy.
-- The 256 dummy bits are drawn with ieee.math_real.uniform. rnd_delay takes
-- the values 0, 1, 2, ... in turn, so every delay 0..D is exercised.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use ieee.math_real.all;
use std.textio.all;
use std.env.all;
use work.tb_aes_util_pkg.all;

entity tb_aes_v1_random is
  generic (
    VECTOR_FILE  : string  := "random_vectors.txt";
    MAX_DUMMY    : natural := 15;
    INJECT_FAULT : boolean := false);   -- expect one cycle less: the run must fail
end entity tb_aes_v1_random;

architecture sim of tb_aes_v1_random is

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd        : std_logic_vector(255 downto 0) := (others => '0');
  signal rnd_delay  : std_logic_vector(7 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v1
    generic map (MAX_DUMMY => MAX_DUMMY)
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd => rnd, rnd_delay => rnd_delay,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    constant ZERO        : std_logic_vector(127 downto 0) := (others => '0');
    file     vectors     : text;
    variable status      : file_open_status;
    variable l           : line;
    variable good        : boolean;
    variable k, p, c     : std_logic_vector(127 downto 0);
    variable r           : std_logic_vector(255 downto 0);
    variable u           : real;
    variable s1, s2      : positive := 42;
    variable n           : natural;
    variable leaked      : boolean;
    variable line_no     : natural := 0;
    variable errors      : natural := 0;
    variable checks      : natural := 0;
    variable expected_latency : natural;
  begin
    expected_latency := MAX_DUMMY + 12;
    if INJECT_FAULT then
      expected_latency := expected_latency - 1;
    end if;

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

      for i in r'range loop
        uniform(s1, s2, u);
        r(i) := '1' when u < 0.5 else '0';
      end loop;

      -- one transaction, same timing convention as encrypt_block
      wait until falling_edge(clk);
      key       <= k;
      plaintext <= p;
      rnd       <= r;
      rnd_delay <= std_logic_vector(to_unsigned(line_no mod 256, 8));
      start     <= '1';
      n := 0;
      leaked := false;
      loop
        wait until falling_edge(clk);
        start <= '0';
        n := n + 1;
        exit when done = '1';
        if ciphertext /= ZERO then
          leaked := true;
        end if;
        assert n < TIMEOUT_CYCLES + MAX_DUMMY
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
    report "tb_aes_v1_random (D = " & natural'image(MAX_DUMMY) & "): "
           & natural'image(line_no) & " blocks simulated";
    end_of_test("tb_aes_v1_random", checks, errors);
    sim_done <= true;
    finish;
  end process;

end architecture sim;
