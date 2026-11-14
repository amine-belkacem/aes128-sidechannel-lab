-- tb_trace_dump_v1.vhd
-- Register-level leakage of the V1 core: for every clock edge of every
-- encryption, the number of flipped bits in each of the five data
-- registers. The registers are internal, so they are read with VHDL-2008
-- external names.
--
-- Input file  (INPUT_FILE):  line 1 = key, then one line per block:
--     plaintext (32 hex)  rnd (64 hex)  rnd_delay (2 hex)
-- Output file (DUMP_FILE):   one line per block:
--     plaintext  ciphertext  then, for each of the D + 12 edges (start edge
--     first), five integers: flips of pt_reg state_reg key_reg dstate_reg dkey_reg
-- sca/dummy_rounds.py recomputes all of them from the Python model.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.textio.all;
use std.env.all;
use work.aes_pkg.all;
use work.tb_aes_util_pkg.all;

entity tb_trace_dump_v1 is
  generic (
    INPUT_FILE : string  := "trace_inputs_v1.txt";
    DUMP_FILE  : string  := "trace_dump_v1.txt";
    MAX_DUMMY  : natural := 15);
end entity tb_trace_dump_v1;

architecture sim of tb_trace_dump_v1 is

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

  type regs_t is array (0 to 4) of word128;

  function hd (a, b : word128) return natural is
    variable n : natural := 0;
  begin
    for i in a'range loop
      if a(i) /= b(i) then
        n := n + 1;
      end if;
    end loop;
    return n;
  end function;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v1
    generic map (MAX_DUMMY => MAX_DUMMY)
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd => rnd, rnd_delay => rnd_delay,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    alias pt_r     is <<signal .tb_trace_dump_v1.dut.pt_reg     : block_t>>;
    alias state_r  is <<signal .tb_trace_dump_v1.dut.state_reg  : block_t>>;
    alias key_r    is <<signal .tb_trace_dump_v1.dut.key_reg    : block_t>>;
    alias dstate_r is <<signal .tb_trace_dump_v1.dut.dstate_reg : block_t>>;
    alias dkey_r   is <<signal .tb_trace_dump_v1.dut.dkey_reg   : block_t>>;

    constant EDGES : natural := MAX_DUMMY + 12;
    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout, lpre : line;
    variable good      : boolean;
    variable k, p      : std_logic_vector(127 downto 0);
    variable r         : std_logic_vector(255 downto 0);
    variable d         : std_logic_vector(7 downto 0);
    variable prev, curr : regs_t;
    variable count     : natural := 0;

    impure function snapshot return regs_t is
    begin
      return (to_word(pt_r), to_word(state_r), to_word(key_r),
              to_word(dstate_r), to_word(dkey_r));
    end function;
  begin
    file_open(status, fin, INPUT_FILE, read_mode);
    assert status = open_ok report "ECHEC cannot open " & INPUT_FILE severity failure;
    file_open(status, fout, DUMP_FILE, write_mode);
    assert status = open_ok report "ECHEC cannot create " & DUMP_FILE severity failure;

    readline(fin, lin);
    hread(lin, k, good);
    assert good report "ECHEC first line must be the key" severity failure;
    key <= k;

    wait for 3 * CLK_PERIOD;
    wait until falling_edge(clk);
    rst <= '0';

    while not endfile(fin) loop
      readline(fin, lin);
      hread(lin, p, good);
      if good then hread(lin, r, good); end if;
      if good then hread(lin, d, good); end if;
      assert good report "ECHEC malformed input line" severity failure;

      wait until falling_edge(clk);
      plaintext <= p;
      rnd       <= r;
      rnd_delay <= d;
      start     <= '1';
      prev := snapshot;

      for edge in 1 to EDGES loop
        wait until falling_edge(clk);
        start <= '0';
        curr := snapshot;
        for i in 0 to 4 loop
          write(lout, ' ');
          write(lout, hd(prev(i), curr(i)));
        end loop;
        prev := curr;
      end loop;
      assert done = '1'
        report "ECHEC done is not high after D + 12 edges" severity failure;

      -- plaintext and ciphertext first, then the flips
      hwrite(lpre, p);
      write(lpre, ' ');
      hwrite(lpre, ciphertext);
      write(lpre, lout.all);
      writeline(fout, lpre);
      deallocate(lout);
      count := count + 1;
    end loop;

    file_close(fin);
    file_close(fout);
    report "tb_trace_dump_v1: " & natural'image(count) & " encryptions recorded";
    sim_done <= true;
    finish;
  end process;

end architecture sim;
