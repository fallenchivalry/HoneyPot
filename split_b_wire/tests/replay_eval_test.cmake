# Runs hp_tracegen then hp_replay_eval; fails if the comparison is not perfect.
execute_process(COMMAND ${TRACEGEN} ${WORKDIR}/mvp.pcap ${WORKDIR}/mvp_truth.csv --seed 1 RESULT_VARIABLE r1)
if(NOT r1 EQUAL 0)
  message(FATAL_ERROR "hp_tracegen failed (${r1})")
endif()
execute_process(COMMAND ${EVAL} ${WORKDIR}/mvp.pcap ${WORKDIR}/mvp_truth.csv --config ${CONFIG} --verify --skip-none
  RESULT_VARIABLE r2 OUTPUT_VARIABLE out)
message("${out}")
if(NOT r2 EQUAL 0)
  message(FATAL_ERROR "hp_replay_eval reported a mismatch (${r2})")
endif()

# The all-scan-types trace, both SYN modes side by side (informational: must run cleanly).
execute_process(COMMAND ${TRACEGEN} ${WORKDIR}/compare.pcap ${WORKDIR}/compare_truth.csv --seed 1 --scenario compare
  RESULT_VARIABLE r3)
if(NOT r3 EQUAL 0)
  message(FATAL_ERROR "hp_tracegen --scenario compare failed (${r3})")
endif()
execute_process(COMMAND ${EVAL} ${WORKDIR}/compare.pcap ${WORKDIR}/compare_truth.csv --config ${CONFIG} --verify --skip-none --compare
  RESULT_VARIABLE r4 OUTPUT_VARIABLE out2)
message("${out2}")
if(NOT r4 EQUAL 0)
  message(FATAL_ERROR "hp_replay_eval --compare failed (${r4})")
endif()
