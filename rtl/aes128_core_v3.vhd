-- aes128_core_v3.vhd
-- AES-128 with domain-oriented masking, two shares (variant V3).
--
-- Same masking scheme as V2 (state = t0 xor t1, linear layers per share,
-- round key on share 0, key schedule not masked), but the 16 S-boxes are
-- dom_sbox instances: every cross-domain product sits in a flip-flop
-- before it can meet the rest of its domain, so a glitch can no longer
-- show an unmasked value (the weakness of V2 in milestone 7).
--
-- The price is latency. A round takes 6 cycles: banks A to E of the
-- S-boxes, then the state register. One block = 1 load + 60 = 61 cycles.
-- The state is stored in the composite-field basis of the S-box (t_i =
-- TO_TOWER(share i)): the first masked product then reads its operands
-- straight from flip-flops. ShiftRows, MixColumns and AddRoundKey work on
-- the AES-basis S-box outputs, and TO_TOWER is applied, share by share,
-- before the state register.
--
-- Randomness:
--   rnd_mask  (128 bits) sampled with start: t0 <= T(pt xor key xor mask),
--             t1 <= T(mask).
--   rnd_round (576 bits) must be fresh for each round and stable during
--             its banks A..E; S-box j uses bits 575-36j downto 540-36j
--             (nibble packing: see dom_sbox.vhd).
--
-- The ciphertext port shows FROM_TOWER(t0 xor t1) only when valid. Each
-- share is gated with valid BEFORE the XOR (kept nodes), so the two shares
-- never meet in a gate while a block is being encrypted.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_pkg.all;
use work.aes_masked_pkg.all;

entity aes128_core_v3 is
  port (
    clk        : in  std_logic;
    rst        : in  std_logic;                       -- synchronous, active high
    start      : in  std_logic;                       -- ignored while busy
    key        : in  std_logic_vector(127 downto 0);
    plaintext  : in  std_logic_vector(127 downto 0);
    rnd_mask   : in  std_logic_vector(127 downto 0);
    rnd_round  : in  std_logic_vector(575 downto 0);
    ciphertext : out std_logic_vector(127 downto 0);
    busy       : out std_logic;
    done       : out std_logic                        -- one-cycle pulse
  );
end entity aes128_core_v3;

architecture rtl of aes128_core_v3 is

  constant PHASES : natural := 6;                     -- banks A..E, then the state

  signal t0_reg, t1_reg : block_t;                    -- state shares, tower basis
  signal key_reg        : block_t;
  signal round_reg      : natural range 1 to NUM_ROUNDS;
  signal phase_reg      : natural range 1 to PHASES;
  signal busy_reg       : std_logic;
  signal done_reg       : std_logic;
  signal valid_reg      : std_logic;

  signal en             : std_logic_vector(4 downto 0);
  signal round_key_next : block_t;
  signal sb0, sb1       : block_t;                    -- S-box output shares, AES basis
  signal s0_next        : block_t;
  signal s1_next        : block_t;
  signal pipe_all       : std_logic_vector(16 * 120 - 1 downto 0);   -- read by the dump bench
  signal ct0, ct1       : block_t;
  attribute keep : boolean;
  attribute keep of ct0, ct1 : signal is true;

  function share_lin (s : block_t; is_final : boolean) return block_t is
  begin
    if is_final then
      return shift_rows(s);
    end if;
    return mix_columns(shift_rows(s));
  end function;

  function tower (s : block_t) return block_t is
    variable o : block_t;
  begin
    for j in 0 to BLOCK_BYTES - 1 loop
      o(j) := lin_map(TO_TOWER, s(j));
    end loop;
    return o;
  end function;

begin

  round_key_next <= next_round_key(key_reg, RCON(round_reg));

  enables : for k in 0 to 4 generate
    en(k) <= '1' when busy_reg = '1' and phase_reg = k + 1 else '0';
  end generate;

  sboxes : for j in 0 to BLOCK_BYTES - 1 generate
    sb : entity work.dom_sbox
      port map (clk  => clk, en => en, t0 => t0_reg(j), t1 => t1_reg(j),
                rnd  => rnd_round(575 - 36 * j downto 540 - 36 * j),
                y0   => sb0(j), y1 => sb1(j),
                pipe => pipe_all(1919 - 120 * j downto 1800 - 120 * j));
  end generate;

  s0_next <= add_round_key(share_lin(sb0, round_reg = NUM_ROUNDS), round_key_next);
  s1_next <= share_lin(sb1, round_reg = NUM_ROUNDS);

  process (clk)
  begin
    if rising_edge(clk) then
      done_reg <= '0';

      if rst = '1' then
        busy_reg  <= '0';
        valid_reg <= '0';
        round_reg <= 1;
        phase_reg <= 1;
        t0_reg    <= (others => (others => '0'));
        t1_reg    <= (others => (others => '0'));
        key_reg   <= (others => (others => '0'));

      elsif busy_reg = '0' then
        if start = '1' then
          t0_reg    <= tower(add_round_key(add_round_key(to_block(plaintext), to_block(key)),
                                           to_block(rnd_mask)));
          t1_reg    <= tower(to_block(rnd_mask));
          key_reg   <= to_block(key);
          round_reg <= 1;
          phase_reg <= 1;
          busy_reg  <= '1';
          valid_reg <= '0';
        end if;

      elsif phase_reg < PHASES then             -- banks A..E load (en above)
        phase_reg <= phase_reg + 1;

      else                                      -- end of the round: new state
        t0_reg    <= tower(s0_next);
        t1_reg    <= tower(s1_next);
        key_reg   <= round_key_next;
        phase_reg <= 1;
        if round_reg = NUM_ROUNDS then
          busy_reg  <= '0';
          done_reg  <= '1';
          valid_reg <= '1';
          round_reg <= 1;
        else
          round_reg <= round_reg + 1;
        end if;
      end if;
    end if;
  end process;

  gate : for j in 0 to BLOCK_BYTES - 1 generate
    ct0(j) <= t0_reg(j) when valid_reg = '1' else (others => '0');
    ct1(j) <= t1_reg(j) when valid_reg = '1' else (others => '0');
  end generate;

  out_map : for j in 0 to BLOCK_BYTES - 1 generate
    ciphertext(127 - 8 * j downto 120 - 8 * j) <= lin_map(FROM_TOWER, ct0(j) xor ct1(j));
  end generate;
  busy <= busy_reg;
  done <= done_reg;

end architecture rtl;
