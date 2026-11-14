-- aes128_core.vhd
-- Unprotected AES-128 encryption core (variant V0 of the project).
--
-- Iterative architecture: one 128-bit state register, 16 S-boxes in
-- parallel and one full round per clock cycle. The round keys are computed
-- on the fly in a second 128-bit register, so no key RAM is needed.
--
-- Timing, counted in rising clock edges:
--   edge 0       start = '1' is sampled: state <= plaintext xor key
--   edges 1..10  rounds 1..10
--   after edge 10 done = '1' for one cycle and ciphertext is valid
-- That makes 11 cycles per block. The ciphertext output is the state
-- register itself and stays valid until the next start.
--
-- I picked this structure on purpose: it is the one used by the public FPGA
-- trace sets, and the register update round 9 -> round 10 is the classic
-- Hamming-distance target of a hardware CPA (attacked from the ciphertext).

library ieee;
use ieee.std_logic_1164.all;
use work.aes_pkg.all;

entity aes128_core is
  port (
    clk        : in  std_logic;
    rst        : in  std_logic;                     -- synchronous, active high
    start      : in  std_logic;                     -- ignored while busy
    key        : in  std_logic_vector(127 downto 0);
    plaintext  : in  std_logic_vector(127 downto 0);
    ciphertext : out std_logic_vector(127 downto 0);
    busy       : out std_logic;
    done       : out std_logic                      -- one-cycle pulse
  );
end entity aes128_core;

architecture rtl of aes128_core is

  signal state_reg : block_t;
  signal key_reg   : block_t;                       -- round key of the last round done
  signal round_reg : natural range 1 to NUM_ROUNDS;  -- next round to compute
  signal busy_reg  : std_logic;
  signal done_reg  : std_logic;

  -- combinational next values
  signal round_key_next : block_t;
  signal state_next     : block_t;

begin

  round_key_next <= next_round_key(key_reg, RCON(round_reg));
  state_next     <= aes_round(state_reg, round_key_next, round_reg = NUM_ROUNDS);

  process (clk)
  begin
    if rising_edge(clk) then
      done_reg <= '0';

      if rst = '1' then
        busy_reg  <= '0';
        round_reg <= 1;
        -- clearing the datapath registers is not needed for function, but it
        -- gives a known starting point for the power traces
        state_reg <= (others => (others => '0'));
        key_reg   <= (others => (others => '0'));

      elsif busy_reg = '0' then
        if start = '1' then
          state_reg <= add_round_key(to_block(plaintext), to_block(key));
          key_reg   <= to_block(key);
          round_reg <= 1;
          busy_reg  <= '1';
        end if;

      else
        state_reg <= state_next;
        key_reg   <= round_key_next;
        if round_reg = NUM_ROUNDS then
          busy_reg  <= '0';
          done_reg  <= '1';
          round_reg <= 1;
        else
          round_reg <= round_reg + 1;
        end if;
      end if;
    end if;
  end process;

  ciphertext <= to_word(state_reg);
  busy       <= busy_reg;
  done       <= done_reg;

end architecture rtl;
