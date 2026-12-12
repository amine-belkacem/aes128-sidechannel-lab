-- tb_gate_traces_v2.vhd
-- Drives the POST-FIT netlist of the masked V2 core in Questa, like
-- tb_gate_traces.vhd does for V0, with the randomness read from the file.
--
-- Input file  (INPUT_FILE): line 1 = key, then one line per block:
--     plaintext (32 hex)  mask (32 hex)  rnd_round of rounds 1..10 (10 x 96 hex)
-- Output file (CT_FILE):    one ciphertext per line, checked by Python
--
-- Timing per block (CYCLES_PER_BLOCK = 12 falling edges): start with the
-- plaintext and the mask, then rnd_round of round r before rising edge r,
-- then one idle cycle. The clock period is a generic: it must stay above
-- the slow-corner critical path of the masked S-boxes, so that every
-- glitch has died out before the next edge. VHDL-93 for the Intel models.

library ieee;
use ieee.std_logic_1164.all;
use ieee.std_logic_textio.all;
use std.textio.all;

entity tb_gate_traces_v2 is
  generic (
    INPUT_FILE       : string  := "gate_inputs.txt";
    CT_FILE          : string  := "gate_ciphertexts.txt";
    CLK_PERIOD_PS    : natural := 50_000;
    CYCLES_PER_BLOCK : natural := 12);
end entity tb_gate_traces_v2;

architecture sim of tb_gate_traces_v2 is

  constant CLK_PERIOD : time := CLK_PERIOD_PS * 1 ps;

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_mask   : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_round  : std_logic_vector(383 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

  type rounds_t is array (1 to 10) of std_logic_vector(383 downto 0);

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v2
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd_mask => rnd_mask, rnd_round => rnd_round,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout : line;
    variable good      : boolean;
    variable k, p, m   : std_logic_vector(127 downto 0);
    variable rr        : rounds_t;
    variable count     : natural := 0;
  begin
    file_open(status, fin, INPUT_FILE, read_mode);
    assert status = open_ok report "ECHEC cannot open " & INPUT_FILE severity failure;
    file_open(status, fout, CT_FILE, write_mode);
    assert status = open_ok report "ECHEC cannot create " & CT_FILE severity failure;

    readline(fin, lin);
    hread(lin, k, good);
    assert good report "ECHEC first line must be the key" severity failure;
    key <= k;

    for i in 1 to 4 loop
      wait until falling_edge(clk);
    end loop;
    rst <= '0';

    while not endfile(fin) loop
      readline(fin, lin);
      hread(lin, p, good);
      if good then hread(lin, m, good); end if;
      for r in 1 to 10 loop
        if good then hread(lin, rr(r), good); end if;
      end loop;
      assert good report "ECHEC malformed input line" severity failure;

      wait until falling_edge(clk);          -- start sampled on the next rising edge
      plaintext <= p;
      rnd_mask  <= m;
      start     <= '1';
      for r in 1 to 10 loop
        wait until falling_edge(clk);
        start     <= '0';
        rnd_round <= rr(r);
      end loop;
      for i in 1 to CYCLES_PER_BLOCK - 11 loop
        wait until falling_edge(clk);
      end loop;
      assert done = '1' report "ECHEC done is not high after 11 edges" severity failure;
      hwrite(lout, ciphertext);
      writeline(fout, lout);
      count := count + 1;
    end loop;

    file_close(fin);
    file_close(fout);
    report "tb_gate_traces_v2: " & natural'image(count) & " encryptions";
    sim_done <= true;
    wait;
  end process;

end architecture sim;
