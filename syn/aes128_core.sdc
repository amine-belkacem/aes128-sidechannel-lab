# 100 MHz target. The clock constraint only drives the fitter effort; the
# reported Fmax is what the timing analyzer finds, whatever this value is.
create_clock -name clk -period 10.000 [get_ports {clk}]
derive_clock_uncertainty
