# Integration executable. Links whichever splits are enabled; the seams in main.cpp
# are the only edits needed when a real split replaces its mock.
add_executable(hp_app main.cpp)
target_link_libraries(hp_app PRIVATE hp_common)
if(TARGET hp_core)
  target_link_libraries(hp_app PRIVATE hp_core)
  target_compile_definitions(hp_app PRIVATE HP_HAVE_A=1)
endif()
if(TARGET hp_wire)
  target_link_libraries(hp_app PRIVATE hp_wire)
  target_compile_definitions(hp_app PRIVATE HP_HAVE_B=1)
endif()
if(TARGET hp_gateway)
  target_link_libraries(hp_app PRIVATE hp_gateway)
  target_compile_definitions(hp_app PRIVATE HP_HAVE_C=1)
endif()
if(HP_OWN_DS)
  target_compile_definitions(hp_app PRIVATE HP_OWN_DS=1)
endif()
hp_target_setup(hp_app)

# Smoke test: run from the repo root so config/honeypot.cfg is found.
add_test(NAME app_demo COMMAND hp_app --demo WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
