cmake_minimum_required(VERSION 3.12)
project(mcrelay${EXEC_SUFFIX}
	VERSION 1.3
	LANGUAGES C)
find_package(Git QUIET)
# Hardening baseline: stack protector, PIE, full RELRO, and non-executable stack for every target. _FORTIFY_SOURCE
# applies to optimized build types only; Debug stays unfortified because the macro is a no-op without optimization.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
	set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type." FORCE)
endif()
add_compile_options(-fstack-protector-strong -fPIE
	$<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>
	$<$<CONFIG:RelWithDebInfo>:-D_FORTIFY_SOURCE=2>
	$<$<CONFIG:MinSizeRel>:-D_FORTIFY_SOURCE=2>)
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack")
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(MCRELAY_VERSION_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/version.h")
add_custom_target(version_header ALL
	COMMAND ${CMAKE_COMMAND}
		"-DGIT_EXECUTABLE=${GIT_EXECUTABLE}"
		"-DOUTPUT_FILE=${MCRELAY_VERSION_HEADER}"
		"-DSOURCE_DIRECTORY=${CMAKE_CURRENT_SOURCE_DIR}"
		-P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake"
	BYPRODUCTS "${MCRELAY_VERSION_HEADER}"
	VERBATIM)
set(RESOLVER_DNS_SOURCES src/resolver/dns.c src/resolver/dns_address.c src/resolver/dns_srv.c)
add_executable(mcrelay${EXEC_SUFFIX}
	src/basic.c src/config.c src/connection/setup.c src/connection/setup_long.c src/connection/setup_short.c
	src/listener/admission.c src/listener/connection.c src/listener/connection_route.c src/listener/dispatch.c src/listener/events.c src/listener/generation.c
	src/listener/metrics.c src/listener/metrics_runtime.c src/listener/reload.c src/listener/runtime.c src/listener/short.c src/listener/socket.c src/listener/workers.c
	src/log.c src/main.c src/metrics.c src/network.c src/process.c src/timeutil.c src/version_info.c
	src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/helper.c src/resolver/hosts.c src/resolver/hosts_watch.c
	src/resolver/ipc.c src/resolver/ipc_assembly.c src/resolver/supervisor.c src/resolver/util.c
	src/route/bindings.c src/route/endpoint.c src/route/generation.c src/route/generation_registry.c src/route/prewarmer.c src/route/resolution.c src/route/table.c src/route/waiter.c
	src/protocol/common.c src/protocol/handshake.c
	src/protocol/handshake_legacy.c src/protocol/proxy.c)
add_dependencies(mcrelay${EXEC_SUFFIX} version_header)
option(DEBUG_MODE "Allow FIFO as config input (debug)" OFF)
option(UBSAN_TEST "Build the undefined-behavior sanitizer test" OFF)
if(DEBUG_MODE)
	target_compile_definitions(mcrelay${EXEC_SUFFIX} PRIVATE _GNU_SOURCE DEBUG_MODE=true)
else()
	target_compile_definitions(mcrelay${EXEC_SUFFIX} PRIVATE _GNU_SOURCE DEBUG_MODE=false)
endif()
target_include_directories(mcrelay${EXEC_SUFFIX} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(mcrelay${EXEC_SUFFIX} -lresolv -lcjson -lsystemd)

include(CTest)
if(BUILD_TESTING)
	find_package(Python3 3.8 COMPONENTS Interpreter QUIET)
	if(Python3_Interpreter_FOUND)
		add_test(NAME inbound_proxy COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/inbound_proxy.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
		add_test(NAME log_rotation COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/log_rotation.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
		find_program(LOGROTATE_EXECUTABLE logrotate)
		if(LOGROTATE_EXECUTABLE)
			add_test(NAME logrotate_stanzas COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/log_rotation.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}> "${LOGROTATE_EXECUTABLE}")
		endif()
		add_test(NAME proxy_v2 COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/proxy_v2.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
		add_test(NAME proxy_chain COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/proxy_chain.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
		find_program(HAPROXY_EXECUTABLE haproxy)
		if(HAPROXY_EXECUTABLE)
			add_test(NAME proxy_haproxy COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/proxy_chain.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}> "${HAPROXY_EXECUTABLE}")
		endif()
		add_test(NAME ci_release COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/ci_release.py")
		add_test(NAME packaging_preflight COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/packaging_preflight.py")
		add_test(NAME packaging_purge COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/packaging_purge.py")
		add_test(NAME version_log COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/version_log.py" $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
		add_test(NAME metrics_report COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/metrics_report.py")
		add_test(NAME version_log_report COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/version_log.py"
			$<TARGET_FILE:mcrelay${EXEC_SUFFIX}> "${CMAKE_CURRENT_SOURCE_DIR}/tools/metrics-report.py")
	endif()
	add_executable(config_cache_test tests/config_cache.c src/basic.c src/config.c src/log.c src/network.c)
	target_include_directories(config_cache_test PRIVATE src)
	target_compile_definitions(config_cache_test PRIVATE _GNU_SOURCE DEBUG_MODE=false)
	target_link_libraries(config_cache_test -lcjson)
	add_test(NAME config_cache COMMAND config_cache_test)
	add_executable(config_parse_test tests/config_parse.c src/basic.c src/config.c src/log.c src/network.c)
	target_include_directories(config_parse_test PRIVATE src)
	target_compile_definitions(config_parse_test PRIVATE _GNU_SOURCE DEBUG_MODE=false)
	target_link_libraries(config_parse_test -lcjson)
	add_test(NAME config_parse COMMAND config_parse_test)
	if(GIT_FOUND)
		add_test(
			NAME version
			COMMAND ${CMAKE_COMMAND}
				"-DGIT_EXECUTABLE=${GIT_EXECUTABLE}"
				"-DTEST_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}"
				"-DVERSION_SCRIPT=${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake"
				-P "${CMAKE_CURRENT_SOURCE_DIR}/tests/version.cmake"
		)
	endif()

	add_executable(dns_records_test tests/dns_records.c tests/dns_message_builder.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
	target_include_directories(dns_records_test PRIVATE src)
	target_compile_definitions(dns_records_test PRIVATE _GNU_SOURCE)
	target_link_libraries(dns_records_test -lresolv)
	set_target_properties(dns_records_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=__res_nclose -Wl,--wrap=__res_ninit -Wl,--wrap=res_nmkquery -Wl,--wrap=res_nquery -Wl,--wrap=res_nsearch -Wl,--wrap=res_nsend")
	add_test(NAME dns_records COMMAND dns_records_test)
	add_executable(dns_srv_records_test tests/dns_srv_records.c tests/dns_message_builder.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
	target_include_directories(dns_srv_records_test PRIVATE src)
	target_compile_definitions(dns_srv_records_test PRIVATE _GNU_SOURCE)
	target_link_libraries(dns_srv_records_test -lresolv)
	set_target_properties(dns_srv_records_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=__res_nclose -Wl,--wrap=__res_ninit -Wl,--wrap=res_nmkquery -Wl,--wrap=res_nquery -Wl,--wrap=res_nsearch -Wl,--wrap=res_nsend")
	add_test(NAME dns_srv_records COMMAND dns_srv_records_test)
	add_executable(freadall_test tests/freadall.c src/basic.c)
	target_include_directories(freadall_test PRIVATE src)
	target_compile_definitions(freadall_test PRIVATE _GNU_SOURCE)
	add_test(NAME freadall COMMAND freadall_test)
	add_executable(hosts_test tests/hosts.c src/resolver/hosts.c src/network.c)
	target_include_directories(hosts_test PRIVATE src)
	target_compile_definitions(hosts_test PRIVATE _GNU_SOURCE)
	target_link_libraries(hosts_test -lresolv)
	add_test(NAME hosts COMMAND hosts_test)
	add_executable(hosts_watch_test tests/hosts_watch.c src/resolver/hosts_watch.c)
	target_include_directories(hosts_watch_test PRIVATE src)
	target_compile_definitions(hosts_watch_test PRIVATE _GNU_SOURCE)
	add_test(NAME hosts_watch COMMAND hosts_watch_test)
	add_executable(listener_events_test tests/listener_events.c src/listener/events.c src/resolver/hosts_watch.c)
	target_include_directories(listener_events_test PRIVATE src)
	target_compile_definitions(listener_events_test PRIVATE _GNU_SOURCE)
	set_target_properties(listener_events_test PROPERTIES LINK_FLAGS "-Wl,--wrap=epoll_create1")
	add_test(NAME listener_events COMMAND listener_events_test)
	set_tests_properties(listener_events PROPERTIES TIMEOUT 10)
	add_executable(listener_metrics_test tests/listener_metrics.c src/basic.c src/listener/metrics.c src/log.c src/metrics.c src/timeutil.c)
	target_include_directories(listener_metrics_test PRIVATE src)
	target_compile_definitions(listener_metrics_test PRIVATE _GNU_SOURCE)
	add_test(NAME listener_metrics COMMAND listener_metrics_test)
	file(GLOB_RECURSE LOG_AUDIT_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c" "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h")
	list(SORT LOG_AUDIT_SOURCES)
	add_executable(log_audit_test tests/log_audit.c)
	add_test(NAME log_audit COMMAND log_audit_test ${LOG_AUDIT_SOURCES})
	add_executable(log_escape_test tests/log_escape.c src/basic.c src/connection/setup.c src/log.c)
	target_include_directories(log_escape_test PRIVATE src)
	target_compile_definitions(log_escape_test PRIVATE _GNU_SOURCE)
	add_test(NAME log_escape COMMAND log_escape_test)
	add_executable(log_file_test tests/log_file.c src/basic.c src/log.c)
	target_include_directories(log_file_test PRIVATE src)
	target_compile_definitions(log_file_test PRIVATE _GNU_SOURCE)
	set_target_properties(log_file_test PROPERTIES LINK_FLAGS "-Wl,--wrap=close -Wl,--wrap=writev")
	add_test(NAME log_file COMMAND log_file_test)
	add_executable(metrics_test tests/metrics.c src/metrics.c src/timeutil.c)
	target_include_directories(metrics_test PRIVATE src)
	target_compile_definitions(metrics_test PRIVATE _GNU_SOURCE)
	add_test(NAME metrics COMMAND metrics_test)
	add_executable(timeutil_test tests/timeutil.c src/timeutil.c)
	target_include_directories(timeutil_test PRIVATE src)
	target_compile_definitions(timeutil_test PRIVATE _GNU_SOURCE)
	add_test(NAME timeutil COMMAND timeutil_test)

	add_test(
		NAME cli
		COMMAND ${CMAKE_COMMAND}
			"-DMCRELAY=$<TARGET_FILE:mcrelay${EXEC_SUFFIX}>"
			"-DTEST_DIRECTORY=${CMAKE_CURRENT_BINARY_DIR}"
			-P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli.cmake"
	)

	add_executable(network_resolve_test tests/network_resolve.c src/network.c)
	target_include_directories(network_resolve_test PRIVATE src)
	target_compile_definitions(network_resolve_test PRIVATE _GNU_SOURCE)
	add_test(NAME network_resolve COMMAND network_resolve_test)
	add_executable(network_connect_test tests/network_connect.c src/network.c)
	target_include_directories(network_connect_test PRIVATE src)
	target_compile_definitions(network_connect_test PRIVATE _GNU_SOURCE)
	set_target_properties(network_connect_test PROPERTIES LINK_FLAGS "-Wl,--wrap=connect")
	add_test(NAME network_connect COMMAND network_connect_test)
	add_executable(network_relay_test tests/network_relay.c src/network.c)
	target_include_directories(network_relay_test PRIVATE src)
	target_compile_definitions(network_relay_test PRIVATE _GNU_SOURCE NET_RELAY_IDLE_TIMEOUT_SEC=1)
	set_target_properties(network_relay_test PROPERTIES LINK_FLAGS "-Wl,--wrap=send")
	add_test(NAME network_relay COMMAND network_relay_test)
	add_executable(protocol_packets_test tests/protocol_packets.c src/basic.c src/protocol/common.c src/protocol/handshake.c src/protocol/handshake_legacy.c)
	target_compile_definitions(protocol_packets_test PRIVATE _GNU_SOURCE)
	target_link_libraries(protocol_packets_test -lcjson)
	add_test(NAME protocol_packets COMMAND protocol_packets_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/rawpackets")
	add_executable(protocol_proxy_test tests/protocol_proxy.c src/network.c src/protocol/proxy.c)
	target_include_directories(protocol_proxy_test PRIVATE src)
	target_compile_definitions(protocol_proxy_test PRIVATE _GNU_SOURCE)
	add_test(NAME protocol_proxy COMMAND protocol_proxy_test)
	add_executable(connection_setup_short_test
		tests/connection_setup_short.c src/basic.c src/connection/setup.c src/connection/setup_short.c src/log.c
		src/network.c src/protocol/common.c src/protocol/handshake.c src/protocol/handshake_legacy.c src/protocol/proxy.c)
	target_include_directories(connection_setup_short_test PRIVATE src)
	target_compile_definitions(connection_setup_short_test PRIVATE _GNU_SOURCE)
	add_test(NAME connection_setup_short COMMAND connection_setup_short_test)
	add_executable(resolver_cache_test tests/resolver_cache.c src/metrics.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
	target_include_directories(resolver_cache_test PRIVATE src)
	target_compile_definitions(resolver_cache_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_ENTRY_LIMIT=8 RESOLVER_CACHE_OWNED_BYTE_LIMIT=65536 RESOLVER_CACHE_RESULT_BYTE_LIMIT=49152)
	target_link_libraries(resolver_cache_test -lresolv)
	set_target_properties(resolver_cache_test PROPERTIES LINK_FLAGS "-Wl,--wrap=calloc")
	add_test(NAME resolver_cache COMMAND resolver_cache_test)
	add_executable(resolver_helper_test
		tests/resolver_helper.c src/metrics.c src/process.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/helper.c
		src/resolver/ipc.c src/resolver/ipc_assembly.c src/resolver/util.c)
	target_include_directories(resolver_helper_test PRIVATE src)
	target_compile_definitions(resolver_helper_test PRIVATE _GNU_SOURCE)
	target_link_libraries(resolver_helper_test -lresolv)
	set_target_properties(resolver_helper_test PROPERTIES LINK_FLAGS "-Wl,--wrap=dns_address_lookup -Wl,--wrap=dns_srv_lookup -Wl,--wrap=prctl")
	add_test(NAME resolver_helper COMMAND resolver_helper_test)
	add_executable(resolver_ipc_test tests/resolver_ipc.c src/timeutil.c src/resolver/ipc.c)
	target_include_directories(resolver_ipc_test PRIVATE src)
	target_compile_definitions(resolver_ipc_test PRIVATE _GNU_SOURCE)
	add_test(NAME resolver_ipc COMMAND resolver_ipc_test)
	add_executable(resolver_ipc_assembly_test
		tests/resolver_ipc_assembly.c src/metrics.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/ipc.c src/resolver/ipc_assembly.c src/resolver/util.c)
	target_include_directories(resolver_ipc_assembly_test PRIVATE src)
	target_compile_definitions(resolver_ipc_assembly_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_RESULT_BYTE_LIMIT=49152 RESOLVER_REPLY_ASSEMBLY_BYTE_LIMIT=65536)
	target_link_libraries(resolver_ipc_assembly_test -lresolv)
	set_target_properties(resolver_ipc_assembly_test PROPERTIES LINK_FLAGS "-Wl,--wrap=calloc")
	add_test(NAME resolver_ipc_assembly COMMAND resolver_ipc_assembly_test)
	set(RESOLVER_SUPERVISOR_TEST_LINK_FLAGS "-Wl,--wrap=calloc -Wl,--wrap=clock_gettime -Wl,--wrap=dns_address_lookup -Wl,--wrap=epoll_ctl -Wl,--wrap=kill")
	string(APPEND RESOLVER_SUPERVISOR_TEST_LINK_FLAGS " -Wl,--wrap=resolver_cache_entry_retain -Wl,--wrap=resolver_helper_process_start -Wl,--wrap=send")
	string(APPEND RESOLVER_SUPERVISOR_TEST_LINK_FLAGS " -Wl,--wrap=timerfd_settime -Wl,--wrap=waitpid")
	add_executable(resolver_supervisor_test
		tests/resolver_supervisor.c src/metrics.c src/process.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/helper.c src/resolver/ipc.c
		src/resolver/ipc_assembly.c src/resolver/supervisor.c src/resolver/util.c)
	target_include_directories(resolver_supervisor_test PRIVATE src)
	target_compile_definitions(resolver_supervisor_test PRIVATE _GNU_SOURCE RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE=1 RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT=2
		RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT=2 RESOLVER_SUPERVISOR_TEST_API RESOLVER_SUPERVISOR_JOB_LIMIT=4)
	target_link_libraries(resolver_supervisor_test -lresolv)
	set_target_properties(resolver_supervisor_test PROPERTIES LINK_FLAGS "${RESOLVER_SUPERVISOR_TEST_LINK_FLAGS}")
	add_test(NAME resolver_supervisor COMMAND resolver_supervisor_test)
	add_executable(route_bindings_test
		tests/route_bindings.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c src/resolver/util.c src/route/bindings.c src/route/table.c)
	target_include_directories(route_bindings_test PRIVATE src)
	target_compile_definitions(route_bindings_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_ENTRY_LIMIT=4)
	target_link_libraries(route_bindings_test -lcjson -lresolv)
	add_test(NAME route_bindings COMMAND route_bindings_test)
	add_executable(route_endpoint_test
		tests/route_endpoint.c src/metrics.c src/network.c src/timeutil.c src/protocol/proxy.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
		src/resolver/util.c src/route/bindings.c src/route/endpoint.c src/route/prewarmer.c src/route/resolution.c src/route/table.c)
	target_include_directories(route_endpoint_test PRIVATE src)
	target_compile_definitions(route_endpoint_test PRIVATE _GNU_SOURCE)
	target_link_libraries(route_endpoint_test -lcjson -lresolv)
	set_target_properties(route_endpoint_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_schedule -Wl,--wrap=route_generation_bindings\
		-Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_routes")
	add_test(NAME route_endpoint COMMAND route_endpoint_test)
	add_executable(route_generation_test tests/route_generation.c src/route/generation.c)
	target_include_directories(route_generation_test PRIVATE src)
	target_compile_definitions(route_generation_test PRIVATE _GNU_SOURCE)
	set_target_properties(route_generation_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=config_destroy -Wl,--wrap=hosts_table_destroy -Wl,--wrap=route_bindings_destroy -Wl,--wrap=route_resolution_destroy -Wl,--wrap=route_table_destroy")
	add_test(NAME route_generation COMMAND route_generation_test)
	add_executable(route_generation_registry_test tests/route_generation_registry.c src/timeutil.c src/route/generation_registry.c)
	target_include_directories(route_generation_registry_test PRIVATE src)
	target_compile_definitions(route_generation_registry_test PRIVATE _GNU_SOURCE)
	set_target_properties(route_generation_registry_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=route_generation_dispose_in_child -Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_reference_count -Wl,--wrap=route_generation_release\
		-Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_retain -Wl,--wrap=route_resolution_background_release\
		-Wl,--wrap=route_resolution_completion_observe_with_supervisor")
	add_test(NAME route_generation_registry COMMAND route_generation_registry_test)
	add_executable(route_prewarmer_test
		tests/route_prewarmer.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c src/resolver/util.c
		src/route/bindings.c src/route/prewarmer.c src/route/table.c)
	target_include_directories(route_prewarmer_test PRIVATE src)
	target_compile_definitions(route_prewarmer_test PRIVATE _GNU_SOURCE)
	target_link_libraries(route_prewarmer_test -lcjson -lresolv)
	add_test(NAME route_prewarmer COMMAND route_prewarmer_test)
	add_executable(route_resolution_test
		tests/route_resolution.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
		src/resolver/util.c src/route/bindings.c src/route/prewarmer.c src/route/resolution.c src/route/table.c)
	target_include_directories(route_resolution_test PRIVATE src)
	target_compile_definitions(route_resolution_test PRIVATE _GNU_SOURCE)
	target_link_libraries(route_resolution_test -lcjson -lresolv)
	set_target_properties(route_resolution_test PROPERTIES LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_schedule")
	add_test(NAME route_resolution COMMAND route_resolution_test)
	add_executable(route_table_test tests/route_table.c src/network.c src/route/table.c)
	target_include_directories(route_table_test PRIVATE src)
	target_compile_definitions(route_table_test PRIVATE _GNU_SOURCE)
	target_link_libraries(route_table_test -lcjson -lresolv)
	add_test(NAME route_table COMMAND route_table_test)
	add_executable(route_waiter_test
		tests/route_waiter.c src/metrics.c src/network.c src/timeutil.c src/protocol/proxy.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
		src/resolver/util.c src/route/bindings.c src/route/endpoint.c src/route/prewarmer.c src/route/resolution.c src/route/table.c
		src/route/waiter.c)
	target_include_directories(route_waiter_test PRIVATE src)
	target_compile_definitions(route_waiter_test PRIVATE _GNU_SOURCE)
	target_link_libraries(route_waiter_test -lcjson -lresolv)
	set_target_properties(route_waiter_test PROPERTIES
		LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_interactive_release -Wl,--wrap=resolver_supervisor_entry_schedule\
		-Wl,--wrap=resolver_supervisor_entry_schedule_interactive")
	set_property(TARGET route_waiter_test APPEND_STRING PROPERTY LINK_FLAGS
		" -Wl,--wrap=route_generation_bindings -Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_release")
	set_property(TARGET route_waiter_test APPEND_STRING PROPERTY LINK_FLAGS
		" -Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_retain -Wl,--wrap=route_generation_routes")
	add_test(NAME route_waiter COMMAND route_waiter_test)
	if(UBSAN_TEST AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
		add_executable(config_parse_ubsan_test tests/config_parse.c src/basic.c src/config.c src/log.c src/network.c)
		target_include_directories(config_parse_ubsan_test PRIVATE src)
		target_compile_definitions(config_parse_ubsan_test PRIVATE _GNU_SOURCE DEBUG_MODE=false)
		target_compile_options(config_parse_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(config_parse_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson)
		add_test(NAME config_parse_ubsan COMMAND config_parse_ubsan_test)
		set_tests_properties(config_parse_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(dns_records_ubsan_test tests/dns_records.c tests/dns_message_builder.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
		target_include_directories(dns_records_ubsan_test PRIVATE src)
		target_compile_definitions(dns_records_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(dns_records_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(dns_records_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(dns_records_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=__res_nclose -Wl,--wrap=__res_ninit -Wl,--wrap=res_nmkquery -Wl,--wrap=res_nquery -Wl,--wrap=res_nsearch -Wl,--wrap=res_nsend")
		add_test(NAME dns_records_ubsan COMMAND dns_records_ubsan_test)
		set_tests_properties(dns_records_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(dns_srv_records_ubsan_test tests/dns_srv_records.c tests/dns_message_builder.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
		target_include_directories(dns_srv_records_ubsan_test PRIVATE src)
		target_compile_definitions(dns_srv_records_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(dns_srv_records_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(dns_srv_records_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(dns_srv_records_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=__res_nclose -Wl,--wrap=__res_ninit -Wl,--wrap=res_nmkquery -Wl,--wrap=res_nquery -Wl,--wrap=res_nsearch -Wl,--wrap=res_nsend")
		add_test(NAME dns_srv_records_ubsan COMMAND dns_srv_records_ubsan_test)
		set_tests_properties(dns_srv_records_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(hosts_ubsan_test tests/hosts.c src/resolver/hosts.c src/network.c)
		target_include_directories(hosts_ubsan_test PRIVATE src)
		target_compile_definitions(hosts_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(hosts_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(hosts_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		add_test(NAME hosts_ubsan COMMAND hosts_ubsan_test)
		set_tests_properties(hosts_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(listener_metrics_ubsan_test tests/listener_metrics.c src/basic.c src/listener/metrics.c src/log.c src/metrics.c src/timeutil.c)
		target_include_directories(listener_metrics_ubsan_test PRIVATE src)
		target_compile_definitions(listener_metrics_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(listener_metrics_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(listener_metrics_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME listener_metrics_ubsan COMMAND listener_metrics_ubsan_test)
		set_tests_properties(listener_metrics_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(metrics_ubsan_test tests/metrics.c src/metrics.c src/timeutil.c)
		target_include_directories(metrics_ubsan_test PRIVATE src)
		target_compile_definitions(metrics_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(metrics_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(metrics_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME metrics_ubsan COMMAND metrics_ubsan_test)
		set_tests_properties(metrics_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(timeutil_ubsan_test tests/timeutil.c src/timeutil.c)
		target_include_directories(timeutil_ubsan_test PRIVATE src)
		target_compile_definitions(timeutil_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(timeutil_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(timeutil_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME timeutil_ubsan COMMAND timeutil_ubsan_test)
		set_tests_properties(timeutil_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")

		add_executable(network_resolve_ubsan_test tests/network_resolve.c src/network.c)
		target_include_directories(network_resolve_ubsan_test PRIVATE src)
		target_compile_definitions(network_resolve_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(network_resolve_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(network_resolve_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME network_resolve_ubsan COMMAND network_resolve_ubsan_test)
		set_tests_properties(network_resolve_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(network_connect_ubsan_test tests/network_connect.c src/network.c)
		target_include_directories(network_connect_ubsan_test PRIVATE src)
		target_compile_definitions(network_connect_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(network_connect_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(network_connect_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		set_target_properties(network_connect_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=connect")
		add_test(NAME network_connect_ubsan COMMAND network_connect_ubsan_test)
		set_tests_properties(network_connect_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(network_relay_ubsan_test tests/network_relay.c src/network.c)
		target_include_directories(network_relay_ubsan_test PRIVATE src)
		target_compile_definitions(network_relay_ubsan_test PRIVATE _GNU_SOURCE NET_RELAY_IDLE_TIMEOUT_SEC=1)
		target_compile_options(network_relay_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(network_relay_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		set_target_properties(network_relay_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=send")
		add_test(NAME network_relay_ubsan COMMAND network_relay_ubsan_test)
		set_tests_properties(network_relay_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")

		add_executable(protocol_packets_ubsan_test tests/protocol_packets.c src/basic.c src/protocol/common.c src/protocol/handshake.c src/protocol/handshake_legacy.c)
		target_compile_definitions(protocol_packets_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(protocol_packets_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(protocol_packets_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson)
		add_test(NAME protocol_packets_ubsan COMMAND protocol_packets_ubsan_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/rawpackets")
		set_tests_properties(protocol_packets_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(protocol_proxy_ubsan_test tests/protocol_proxy.c src/network.c src/protocol/proxy.c)
		target_include_directories(protocol_proxy_ubsan_test PRIVATE src)
		target_compile_definitions(protocol_proxy_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(protocol_proxy_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(protocol_proxy_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME protocol_proxy_ubsan COMMAND protocol_proxy_ubsan_test)
		set_tests_properties(protocol_proxy_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(connection_setup_short_ubsan_test
			tests/connection_setup_short.c src/basic.c src/connection/setup.c src/connection/setup_short.c src/log.c
			src/network.c src/protocol/common.c src/protocol/handshake.c src/protocol/handshake_legacy.c src/protocol/proxy.c)
		target_include_directories(connection_setup_short_ubsan_test PRIVATE src)
		target_compile_definitions(connection_setup_short_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(connection_setup_short_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(connection_setup_short_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME connection_setup_short_ubsan COMMAND connection_setup_short_ubsan_test)
		set_tests_properties(connection_setup_short_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(resolver_cache_ubsan_test tests/resolver_cache.c src/metrics.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/util.c)
		target_include_directories(resolver_cache_ubsan_test PRIVATE src)
		target_compile_definitions(resolver_cache_ubsan_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_ENTRY_LIMIT=8 RESOLVER_CACHE_OWNED_BYTE_LIMIT=65536 RESOLVER_CACHE_RESULT_BYTE_LIMIT=49152)
		target_compile_options(resolver_cache_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(resolver_cache_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(resolver_cache_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=calloc")
		add_test(NAME resolver_cache_ubsan COMMAND resolver_cache_ubsan_test)
		set_tests_properties(resolver_cache_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(resolver_helper_ubsan_test
			tests/resolver_helper.c src/metrics.c src/process.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/helper.c
			src/resolver/ipc.c src/resolver/ipc_assembly.c src/resolver/util.c)
		target_include_directories(resolver_helper_ubsan_test PRIVATE src)
		target_compile_definitions(resolver_helper_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(resolver_helper_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(resolver_helper_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(resolver_helper_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=dns_address_lookup -Wl,--wrap=dns_srv_lookup -Wl,--wrap=prctl")
		add_test(NAME resolver_helper_ubsan COMMAND resolver_helper_ubsan_test)
		set_tests_properties(resolver_helper_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(resolver_ipc_ubsan_test tests/resolver_ipc.c src/timeutil.c src/resolver/ipc.c)
		target_include_directories(resolver_ipc_ubsan_test PRIVATE src)
		target_compile_definitions(resolver_ipc_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(resolver_ipc_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(resolver_ipc_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		add_test(NAME resolver_ipc_ubsan COMMAND resolver_ipc_ubsan_test)
		set_tests_properties(resolver_ipc_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(resolver_ipc_assembly_ubsan_test
			tests/resolver_ipc_assembly.c src/metrics.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/ipc.c src/resolver/ipc_assembly.c src/resolver/util.c)
		target_include_directories(resolver_ipc_assembly_ubsan_test PRIVATE src)
		target_compile_definitions(resolver_ipc_assembly_ubsan_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_RESULT_BYTE_LIMIT=49152 RESOLVER_REPLY_ASSEMBLY_BYTE_LIMIT=65536)
		target_compile_options(resolver_ipc_assembly_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(resolver_ipc_assembly_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(resolver_ipc_assembly_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=calloc")
		add_test(NAME resolver_ipc_assembly_ubsan COMMAND resolver_ipc_assembly_ubsan_test)
		set_tests_properties(resolver_ipc_assembly_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(resolver_supervisor_ubsan_test
			tests/resolver_supervisor.c src/metrics.c src/process.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/helper.c src/resolver/ipc.c
			src/resolver/ipc_assembly.c src/resolver/supervisor.c src/resolver/util.c)
		target_include_directories(resolver_supervisor_ubsan_test PRIVATE src)
		target_compile_definitions(resolver_supervisor_ubsan_test PRIVATE _GNU_SOURCE RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE=1 RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT=2
			RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT=2 RESOLVER_SUPERVISOR_TEST_API RESOLVER_SUPERVISOR_JOB_LIMIT=4)
		target_compile_options(resolver_supervisor_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(resolver_supervisor_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lresolv)
		set_target_properties(resolver_supervisor_ubsan_test PROPERTIES LINK_FLAGS "${RESOLVER_SUPERVISOR_TEST_LINK_FLAGS}")
		add_test(NAME resolver_supervisor_ubsan COMMAND resolver_supervisor_ubsan_test)
		set_tests_properties(resolver_supervisor_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_bindings_ubsan_test
			tests/route_bindings.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c src/resolver/util.c
			src/route/bindings.c src/route/table.c)
		target_include_directories(route_bindings_ubsan_test PRIVATE src)
		target_compile_definitions(route_bindings_ubsan_test PRIVATE _GNU_SOURCE RESOLVER_CACHE_ENTRY_LIMIT=4)
		target_compile_options(route_bindings_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_bindings_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		add_test(NAME route_bindings_ubsan COMMAND route_bindings_ubsan_test)
		set_tests_properties(route_bindings_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_endpoint_ubsan_test
			tests/route_endpoint.c src/metrics.c src/network.c src/timeutil.c src/protocol/proxy.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
			src/resolver/util.c src/route/bindings.c src/route/endpoint.c src/route/prewarmer.c src/route/resolution.c src/route/table.c)
		target_include_directories(route_endpoint_ubsan_test PRIVATE src)
		target_compile_definitions(route_endpoint_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_endpoint_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_endpoint_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		set_target_properties(route_endpoint_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_schedule -Wl,--wrap=route_generation_bindings\
			-Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_routes")
		add_test(NAME route_endpoint_ubsan COMMAND route_endpoint_ubsan_test)
		set_tests_properties(route_endpoint_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_generation_ubsan_test tests/route_generation.c src/route/generation.c)
		target_include_directories(route_generation_ubsan_test PRIVATE src)
		target_compile_definitions(route_generation_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_generation_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_generation_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		set_target_properties(route_generation_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=config_destroy -Wl,--wrap=hosts_table_destroy -Wl,--wrap=route_bindings_destroy -Wl,--wrap=route_resolution_destroy -Wl,--wrap=route_table_destroy")
		add_test(NAME route_generation_ubsan COMMAND route_generation_ubsan_test)
		set_tests_properties(route_generation_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_generation_registry_ubsan_test tests/route_generation_registry.c src/timeutil.c src/route/generation_registry.c)
		target_include_directories(route_generation_registry_ubsan_test PRIVATE src)
		target_compile_definitions(route_generation_registry_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_generation_registry_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_generation_registry_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all)
		set_target_properties(route_generation_registry_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=route_generation_dispose_in_child -Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_reference_count\
			-Wl,--wrap=route_generation_release -Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_retain -Wl,--wrap=route_resolution_background_release\
			-Wl,--wrap=route_resolution_completion_observe_with_supervisor")
		add_test(NAME route_generation_registry_ubsan COMMAND route_generation_registry_ubsan_test)
		set_tests_properties(route_generation_registry_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_prewarmer_ubsan_test
			tests/route_prewarmer.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c src/resolver/util.c
			src/route/bindings.c src/route/prewarmer.c src/route/table.c)
		target_include_directories(route_prewarmer_ubsan_test PRIVATE src)
		target_compile_definitions(route_prewarmer_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_prewarmer_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_prewarmer_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		add_test(NAME route_prewarmer_ubsan COMMAND route_prewarmer_ubsan_test)
		set_tests_properties(route_prewarmer_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_resolution_ubsan_test
			tests/route_resolution.c src/metrics.c src/network.c src/timeutil.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
			src/resolver/util.c src/route/bindings.c src/route/prewarmer.c src/route/resolution.c src/route/table.c)
		target_include_directories(route_resolution_ubsan_test PRIVATE src)
		target_compile_definitions(route_resolution_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_resolution_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_resolution_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		set_target_properties(route_resolution_ubsan_test PROPERTIES LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_schedule")
		add_test(NAME route_resolution_ubsan COMMAND route_resolution_ubsan_test)
		set_tests_properties(route_resolution_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_table_ubsan_test tests/route_table.c src/network.c src/route/table.c)
		target_include_directories(route_table_ubsan_test PRIVATE src)
		target_compile_definitions(route_table_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_table_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_table_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		add_test(NAME route_table_ubsan COMMAND route_table_ubsan_test)
		set_tests_properties(route_table_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
		add_executable(route_waiter_ubsan_test
			tests/route_waiter.c src/metrics.c src/network.c src/timeutil.c src/protocol/proxy.c src/resolver/cache.c ${RESOLVER_DNS_SOURCES} src/resolver/hosts.c
			src/resolver/util.c src/route/bindings.c src/route/endpoint.c src/route/prewarmer.c src/route/resolution.c src/route/table.c
			src/route/waiter.c)
		target_include_directories(route_waiter_ubsan_test PRIVATE src)
		target_compile_definitions(route_waiter_ubsan_test PRIVATE _GNU_SOURCE)
		target_compile_options(route_waiter_ubsan_test PRIVATE -fsanitize=undefined -fno-sanitize-recover=all)
		target_link_libraries(route_waiter_ubsan_test -fsanitize=undefined -fno-sanitize-recover=all -lcjson -lresolv)
		set_target_properties(route_waiter_ubsan_test PROPERTIES
			LINK_FLAGS "-Wl,--wrap=resolver_supervisor_entry_background_release -Wl,--wrap=resolver_supervisor_entry_interactive_release\
			-Wl,--wrap=resolver_supervisor_entry_schedule -Wl,--wrap=resolver_supervisor_entry_schedule_interactive")
		set_property(TARGET route_waiter_ubsan_test APPEND_STRING PROPERTY LINK_FLAGS
			" -Wl,--wrap=route_generation_bindings -Wl,--wrap=route_generation_identity -Wl,--wrap=route_generation_release")
		set_property(TARGET route_waiter_ubsan_test APPEND_STRING PROPERTY LINK_FLAGS
			" -Wl,--wrap=route_generation_resolution -Wl,--wrap=route_generation_retain -Wl,--wrap=route_generation_routes")
		add_test(NAME route_waiter_ubsan COMMAND route_waiter_ubsan_test)
		set_tests_properties(route_waiter_ubsan PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
	endif()

	add_executable(systemd_notify_test tests/systemd_notify.c tests/daemon_fixture.c)
	target_compile_definitions(systemd_notify_test PRIVATE _GNU_SOURCE)
	add_test(NAME systemd_notify COMMAND systemd_notify_test $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)

	add_executable(worker_lifecycle_test tests/worker_lifecycle.c tests/daemon_fixture.c)
	target_compile_definitions(worker_lifecycle_test PRIVATE _GNU_SOURCE)
	add_test(NAME worker_lifecycle COMMAND worker_lifecycle_test $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)

	add_executable(worker_protocol_test tests/worker_protocol.c tests/daemon_fixture.c)
	target_compile_definitions(worker_protocol_test PRIVATE _GNU_SOURCE)
	add_test(NAME worker_protocol COMMAND worker_protocol_test $<TARGET_FILE:mcrelay${EXEC_SUFFIX}> "${CMAKE_CURRENT_SOURCE_DIR}/tests/rawpackets")
	# Observe real listener deadlines without changing production timeout defaults or adding production test hooks.
	get_target_property(MCRELAY_DAEMON_SOURCES mcrelay${EXEC_SUFFIX} SOURCES)
	add_executable(listener_assembly_daemon ${MCRELAY_DAEMON_SOURCES} tests/assembly_timer.c)
	add_dependencies(listener_assembly_daemon version_header)
	target_compile_definitions(listener_assembly_daemon PRIVATE _GNU_SOURCE DEBUG_MODE=false)
	target_include_directories(listener_assembly_daemon PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
	target_link_libraries(listener_assembly_daemon -lresolv -lcjson -lsystemd)
	set_target_properties(listener_assembly_daemon PROPERTIES LINK_FLAGS
		"-Wl,--wrap=accept4 -Wl,--wrap=clock_gettime -Wl,--wrap=close -Wl,--wrap=read -Wl,--wrap=recv -Wl,--wrap=timerfd_create -Wl,--wrap=timerfd_settime -Wl,--wrap=writev")
	add_executable(listener_assembly_test tests/listener_assembly.c)
	target_compile_definitions(listener_assembly_test PRIVATE _GNU_SOURCE)
	add_test(NAME listener_assembly_accept COMMAND listener_assembly_test $<TARGET_FILE:listener_assembly_daemon> accept-delay)
	add_test(NAME listener_assembly_proxy COMMAND listener_assembly_test $<TARGET_FILE:listener_assembly_daemon> proxy)
	add_test(NAME listener_assembly_proxy_v2 COMMAND listener_assembly_test $<TARGET_FILE:listener_assembly_daemon> proxy-v2)
	add_test(NAME listener_assembly_log_io COMMAND listener_assembly_test $<TARGET_FILE:listener_assembly_daemon> log-delay)
	add_test(NAME listener_assembly_controls COMMAND listener_assembly_test $<TARGET_FILE:listener_assembly_daemon> controls)
	set_tests_properties(listener_assembly_accept listener_assembly_proxy listener_assembly_proxy_v2 listener_assembly_log_io listener_assembly_controls PROPERTIES TIMEOUT 120)
	add_executable(worker_cap_daemon ${MCRELAY_DAEMON_SOURCES} tests/connect_pending.c tests/refusal_partial.c)
	add_dependencies(worker_cap_daemon version_header)
	target_compile_definitions(worker_cap_daemon PRIVATE _GNU_SOURCE CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC=1 DEBUG_MODE=false
		LISTENER_CONNECTION_LIMIT=3 LISTENER_WORKER_LIMIT=2)
	target_include_directories(worker_cap_daemon PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
	target_link_libraries(worker_cap_daemon -lresolv -lcjson -lsystemd)
	set_target_properties(worker_cap_daemon PROPERTIES LINK_FLAGS "-Wl,--wrap=connect -Wl,--wrap=send")
	add_executable(worker_cap_test tests/worker_cap.c)
	target_compile_definitions(worker_cap_test PRIVATE _GNU_SOURCE)
	add_test(NAME worker_cap COMMAND worker_cap_test $<TARGET_FILE:worker_cap_daemon> $<TARGET_FILE:worker_cap_daemon>)
	add_executable(listener_shutdown_test tests/listener_shutdown.c)
	target_compile_definitions(listener_shutdown_test PRIVATE _GNU_SOURCE)
	add_test(NAME listener_shutdown COMMAND listener_shutdown_test $<TARGET_FILE:mcrelay${EXEC_SUFFIX}>)
	set_tests_properties(listener_shutdown PROPERTIES TIMEOUT 30)
	add_executable(listener_short_runtime_daemon ${MCRELAY_DAEMON_SOURCES}
		tests/connect_pending.c tests/dns_pending.c tests/hosts_reload_fault.c tests/listener_runtime_hooks.c tests/metrics_timer_fault.c tests/route_waiter_destroy_fault.c)
	add_dependencies(listener_short_runtime_daemon version_header)
	set(LISTENER_SHORT_RUNTIME_HOSTS_FILENAME "${CMAKE_CURRENT_BINARY_DIR}/listener_short_runtime.hosts")
	target_compile_definitions(listener_short_runtime_daemon PRIVATE _GNU_SOURCE CONF_METRICS_MINIMUM_INTERVAL=1 DEBUG_MODE=false LISTENER_CONNECTION_LIMIT=2
		LISTENER_EARLY_COLLECT_TEST LISTENER_READY_FLIP_TEST
		LISTENER_HOSTS_FILENAME="${LISTENER_SHORT_RUNTIME_HOSTS_FILENAME}"
		LISTENER_INITIAL_TIMEOUT_SEC=5 LISTENER_WORKER_LIMIT=1
		LISTENER_ROUTE_TIMER_ARMED_TEST LISTENER_ROUTE_WARMUP_TIMEOUT_SEC=1 LISTENER_SHORT_CONNECT_TIMEOUT_SEC=10 LISTENER_SHORT_LIFETIME_TIMEOUT_SEC=5
		LISTENER_SHORT_RELAY_IDLE_TIMEOUT_SEC=10 LISTENER_TIMER_REARM_TEST)
	target_include_directories(listener_short_runtime_daemon PRIVATE src "${CMAKE_CURRENT_BINARY_DIR}/generated")
	target_link_libraries(listener_short_runtime_daemon -lresolv -lcjson -lsystemd)
	set_target_properties(listener_short_runtime_daemon PROPERTIES
		LINK_FLAGS "-Wl,--wrap=connect -Wl,--wrap=connection_setup_short_prepare -Wl,--wrap=dns_address_lookup -Wl,--wrap=getpeername -Wl,--wrap=hosts_table_load\
		-Wl,--wrap=inotify_init1 -Wl,--wrap=read -Wl,--wrap=route_waiter_destroy -Wl,--wrap=timerfd_settime")
	if(Python3_Interpreter_FOUND)
		add_test(NAME proxy_short_abort COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/inbound_proxy.py" $<TARGET_FILE:listener_short_runtime_daemon> short-abort)
		set_tests_properties(proxy_short_abort PROPERTIES ENVIRONMENT "MCRELAY_TEST_SHORT_SETUP_ABORT=1;MCRELAY_TEST_DNS_FIXED=1")
		add_test(NAME proxy_socket_errors COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/inbound_proxy.py" $<TARGET_FILE:listener_short_runtime_daemon> socket-errors)
		set_tests_properties(proxy_socket_errors PROPERTIES ENVIRONMENT "MCRELAY_TEST_PROXY_PEER_ERROR=1")
	endif()
	add_executable(listener_notify_test tests/listener_notify_test.c tests/listener_notify.c)
	target_compile_definitions(listener_notify_test PRIVATE _GNU_SOURCE)
	add_test(NAME listener_notify COMMAND listener_notify_test)
	add_executable(listener_short_runtime_test tests/listener_short_runtime.c tests/listener_notify.c)
	target_compile_definitions(listener_short_runtime_test PRIVATE _GNU_SOURCE)
	add_test(NAME listener_short_runtime COMMAND listener_short_runtime_test $<TARGET_FILE:listener_short_runtime_daemon> "${LISTENER_SHORT_RUNTIME_HOSTS_FILENAME}")
endif()
