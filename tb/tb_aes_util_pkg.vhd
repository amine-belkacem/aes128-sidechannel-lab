-- tb_aes_util_pkg.vhd
-- Shared testbench helpers: clock period, one-block transaction, and the
-- uniform "ECHEC" check used by every self-checking testbench.
--
-- Driving convention: inputs change on the falling edge and outputs are
-- sampled on the falling edge, so there is never a race with the rising
-- edge that the design uses.

library ieee;
use ieee.std_logic_1164.all;

package tb_aes_util_pkg is

  constant CLK_PERIOD     : time    := 10 ns;
  constant TIMEOUT_CYCLES : natural := 100;  -- above the 61 cycles of V3, the slowest core

  -- Runs one encryption on the core and returns the ciphertext and the
  -- latency in rising edges, from the edge that samples start (counted as
  -- edge 1) to the edge after which done is high.
  procedure encrypt_block (
    signal clk        : in  std_logic;
    signal start      : out std_logic;
    signal key_s      : out std_logic_vector(127 downto 0);
    signal pt_s       : out std_logic_vector(127 downto 0);
    signal ct_s       : in  std_logic_vector(127 downto 0);
    signal done       : in  std_logic;
    constant key      : in  std_logic_vector(127 downto 0);
    constant pt       : in  std_logic_vector(127 downto 0);
    variable ct       : out std_logic_vector(127 downto 0);
    variable cycles   : out natural);

  -- Compares and reports "ECHEC <label>: obtenu <x>, attendu <y>".
  procedure check_word (
    constant label_s  : in    string;
    constant obtained : in    std_logic_vector;
    constant expected : in    std_logic_vector;
    variable errors   : inout natural);

  procedure check_natural (
    constant label_s  : in    string;
    constant obtained : in    natural;
    constant expected : in    natural;
    variable errors   : inout natural);

  -- Final verdict: severity failure (non-zero exit code) if anything failed.
  procedure end_of_test (
    constant tb_name : in string;
    constant checks  : in natural;
    constant errors  : in natural);

end package tb_aes_util_pkg;


package body tb_aes_util_pkg is

  procedure encrypt_block (
    signal clk        : in  std_logic;
    signal start      : out std_logic;
    signal key_s      : out std_logic_vector(127 downto 0);
    signal pt_s       : out std_logic_vector(127 downto 0);
    signal ct_s       : in  std_logic_vector(127 downto 0);
    signal done       : in  std_logic;
    constant key      : in  std_logic_vector(127 downto 0);
    constant pt       : in  std_logic_vector(127 downto 0);
    variable ct       : out std_logic_vector(127 downto 0);
    variable cycles   : out natural) is
    variable n : natural := 0;
  begin
    wait until falling_edge(clk);
    key_s <= key;
    pt_s  <= pt;
    start <= '1';
    loop
      wait until falling_edge(clk);
      start <= '0';
      n := n + 1;
      exit when done = '1';
      assert n < TIMEOUT_CYCLES
        report "ECHEC timeout: done never went high" severity failure;
    end loop;
    ct     := ct_s;
    cycles := n;
  end procedure;

  procedure check_word (
    constant label_s  : in    string;
    constant obtained : in    std_logic_vector;
    constant expected : in    std_logic_vector;
    variable errors   : inout natural) is
  begin
    if obtained /= expected then
      report "ECHEC " & label_s & ": obtenu " & to_hstring(obtained)
             & ", attendu " & to_hstring(expected) severity error;
      errors := errors + 1;
    end if;
  end procedure;

  procedure check_natural (
    constant label_s  : in    string;
    constant obtained : in    natural;
    constant expected : in    natural;
    variable errors   : inout natural) is
  begin
    if obtained /= expected then
      report "ECHEC " & label_s & ": obtenu " & natural'image(obtained)
             & ", attendu " & natural'image(expected) severity error;
      errors := errors + 1;
    end if;
  end procedure;

  procedure end_of_test (
    constant tb_name : in string;
    constant checks  : in natural;
    constant errors  : in natural) is
  begin
    if errors = 0 then
      report tb_name & ": OK, " & natural'image(checks) & " checks passed" severity note;
    else
      report tb_name & ": " & natural'image(errors) & " ECHEC(S) out of "
             & natural'image(checks) & " checks" severity failure;
    end if;
  end procedure;

end package body tb_aes_util_pkg;
