if(NOT DEFINED MCRELAY OR "${MCRELAY}" STREQUAL "")
	message(FATAL_ERROR "MCRELAY is not set")
endif()
if(NOT EXISTS "${MCRELAY}")
	message(FATAL_ERROR "mcrelay executable not found: ${MCRELAY}")
endif()
if(NOT DEFINED TEST_DIRECTORY OR "${TEST_DIRECTORY}" STREQUAL "")
	message(FATAL_ERROR "TEST_DIRECTORY is not set")
endif()

get_filename_component(program_name "${MCRELAY}" NAME)

function(run_cli expected_result)
	execute_process(
		COMMAND "${MCRELAY}" ${ARGN}
		RESULT_VARIABLE result
		OUTPUT_VARIABLE output
		ERROR_VARIABLE error
		TIMEOUT 5
	)
	string(REPLACE ";" " " display_args "${ARGN}")
	if(NOT "${result}" STREQUAL "${expected_result}")
		message(FATAL_ERROR
			"${program_name} ${display_args}: expected exit ${expected_result}, got ${result}\n"
			"stdout:\n${output}\n"
			"stderr:\n${error}"
		)
	endif()
	set(CLI_STDOUT "${output}" PARENT_SCOPE)
	set(CLI_STDERR "${error}" PARENT_SCOPE)
endfunction()

function(assert_contains actual expected description)
	string(FIND "${actual}" "${expected}" position)
	if(position EQUAL -1)
		message(FATAL_ERROR
			"${description}: expected to find:\n${expected}\n"
			"actual output:\n${actual}"
		)
	endif()
endfunction()

function(assert_not_contains actual unexpected description)
	string(FIND "${actual}" "${unexpected}" position)
	if(NOT position EQUAL -1)
		message(FATAL_ERROR
			"${description}: did not expect to find:\n${unexpected}\n"
			"actual output:\n${actual}"
		)
	endif()
endfunction()

function(assert_empty actual description)
	if(NOT "${actual}" STREQUAL "")
		message(FATAL_ERROR "${description}: expected empty output, got:\n${actual}")
	endif()
endfunction()

function(expect_invalid)
	run_cli(22 ${ARGN})
	string(REPLACE ";" " " args_desc "${ARGN}")
	assert_contains(
		"${CLI_STDERR}"
		"Try '${program_name} help' for more information."
		"${args_desc}: invalid command hint"
	)
endfunction()

function(expect_invalid_message expected_message description)
	run_cli(22 ${ARGN})
	assert_contains(
		"${CLI_STDERR}"
		"${expected_message}"
		"${description}"
	)
	assert_contains(
		"${CLI_STDERR}"
		"Try '${program_name} help' for more information."
		"${description} hint"
	)
endfunction()

function(expect_invalid_argument expected_token)
	run_cli(22 ${ARGN})
	string(REPLACE ";" " " args_desc "${ARGN}")
	assert_contains(
		"${CLI_STDERR}"
		"Error: Invalid argument \"${expected_token}\"."
		"${args_desc}: invalid argument message"
	)
	assert_contains(
		"${CLI_STDERR}"
		"Try '${program_name} help' for more information."
		"${args_desc}: invalid argument hint"
	)
endfunction()

run_cli(0 help)
assert_empty("${CLI_STDERR}" "general help stderr")
assert_contains("${CLI_STDOUT}" "Minecraft Relay Server [Version " "general help banner")
assert_not_contains("${CLI_STDOUT}" "/]" "general help empty internal delimiter")
assert_contains("${CLI_STDOUT}" "Usage: ${program_name} <command> ..." "general help usage")
assert_contains(
	"${CLI_STDOUT}"
	"Use \"${program_name} help <command>\" to get help for specific command."
	"general help hint"
)
assert_contains("${CLI_STDOUT}" "dumpconfig" "general help dumpconfig command")

run_cli(0 help dumpconfig)
assert_empty("${CLI_STDERR}" "dumpconfig help stderr")
assert_contains("${CLI_STDOUT}" "Usage: ${program_name} dumpconfig [options]" "dumpconfig help usage")
assert_contains("${CLI_STDOUT}" "-c, --config <config_file>" "dumpconfig help option")
assert_contains("${CLI_STDOUT}" "Default: /etc/mcrelay/config.json" "dumpconfig help default")

run_cli(0 help run)
assert_empty("${CLI_STDERR}" "run help stderr")
assert_contains("${CLI_STDOUT}" "Usage: ${program_name} run [options]" "run help usage")
assert_contains("${CLI_STDOUT}" "-c, --config <config_file>" "run help option")
assert_contains("${CLI_STDOUT}" "Default: /etc/mcrelay/config.json" "run help default")

run_cli(0 help version)
assert_empty("${CLI_STDERR}" "version help stderr")
assert_contains("${CLI_STDOUT}" "Usage: ${program_name} version" "version help usage")

run_cli(0 help help)
assert_empty("${CLI_STDERR}" "help help stderr")
assert_contains("${CLI_STDOUT}" "Usage: ${program_name} help [<command>]" "help help usage")

run_cli(0 version)
assert_empty("${CLI_STDERR}" "version stderr")
assert_contains("${CLI_STDOUT}" "v" "version prefix")
assert_not_contains("${CLI_STDOUT}" "()" "version empty internal delimiter")

string(RANDOM LENGTH 16 ALPHABET 0123456789abcdef random_suffix)
set(hostname_config "${TEST_DIRECTORY}/mcrelay-cli-hostname-${random_suffix}.json")
set(invalid_config "${TEST_DIRECTORY}/mcrelay-cli-invalid-${random_suffix}.json")
set(missing_config "${TEST_DIRECTORY}/mcrelay-cli-missing-${random_suffix}.json")
set(valid_config "${TEST_DIRECTORY}/mcrelay-cli-valid-${random_suffix}.json")
if(EXISTS "${missing_config}")
	message(FATAL_ERROR "generated missing config path exists: ${missing_config}")
endif()

file(WRITE "${invalid_config}" "not valid JSON")
file(WRITE "${valid_config}" [=[
{
  "log": {
    "filename": "/tmp/mcrelay-dump.log",
    "level": 1
  },
  "listen": {
    "address": "127.0.0.1",
    "port": 25566
  },
  "metrics": {
    "interval": 300
  },
  "icon": "/tmp/mcrelay-icon.png",
  "proxy": [
    {
      "vhost": [
        "dump.example.com",
        "dump-alt.example.com"
      ],
      "address": "backend.example.com",
      "rewrite": true,
      "pheader": true
    }
  ]
}
]=])
file(READ "${valid_config}" hostname_config_contents)
string(REPLACE "\"address\": \"127.0.0.1\"" "\"address\": \"localhost\"" hostname_config_contents "${hostname_config_contents}")
file(WRITE "${hostname_config}" "${hostname_config_contents}")

run_cli(0 dumpconfig -c "${valid_config}")
assert_empty("${CLI_STDERR}" "dumpconfig stderr")
assert_contains("${CLI_STDOUT}" "Config Detail:" "dumpconfig heading")
assert_contains("${CLI_STDOUT}" "dump.example.com" "dumpconfig virtual host")
assert_contains("${CLI_STDOUT}" "backend.example.com" "dumpconfig backend")
assert_contains("${CLI_STDOUT}" "/tmp/mcrelay-icon.png" "dumpconfig icon")
assert_contains("${CLI_STDOUT}" "[METRICS]" "dumpconfig metrics heading")
assert_contains("${CLI_STDOUT}" "AllowProxy\tfalse\nProxyVersion\t1\nTrustedSources\t[127.0.0.0/8, ::1]\nUntrustedPolicy\treject" "inbound PROXY defaults")
assert_contains("${CLI_STDOUT}" "Interval\t300" "dumpconfig metrics interval")
assert_contains("${CLI_STDOUT}" "PHeader\t\ttrue\nPHeaderVersion\t1" "outbound PROXY default")
assert_not_contains("${CLI_STDOUT}" "[INFO]" "dumpconfig informational log")
assert_not_contains("${CLI_STDOUT}" "[WARN]" "dumpconfig warning log")
assert_not_contains("${CLI_STDOUT}" "Binary" "dumpconfig removed binary setting")

run_cli(0 dumpconfig --config "${valid_config}")
assert_empty("${CLI_STDERR}" "dumpconfig long option stderr")
assert_contains("${CLI_STDOUT}" "Config Detail:" "dumpconfig long option output")

run_cli(81 dumpconfig -c "${missing_config}")
assert_contains("${CLI_STDOUT}${CLI_STDERR}" "${missing_config}" "dumpconfig short config option")

run_cli(81 dumpconfig --config "${missing_config}")
assert_contains("${CLI_STDOUT}${CLI_STDERR}" "${missing_config}" "dumpconfig long config option")

foreach(config_command dumpconfig run)
	run_cli(79 ${config_command} -c "${invalid_config}")
	assert_contains("${CLI_STDERR}" "Not a valid JSON format" "${config_command} invalid JSON error")
endforeach()

run_cli(80 run -c "${hostname_config}")

run_cli(81 run -c "${missing_config}")
assert_contains("${CLI_STDOUT}${CLI_STDERR}" "${missing_config}" "short config option")

run_cli(81 run --config "${missing_config}")
assert_contains("${CLI_STDOUT}${CLI_STDERR}" "${missing_config}" "long config option")

if(NOT EXISTS "/etc/mcrelay/config.json")
	run_cli(81 dumpconfig)
	assert_contains(
		"${CLI_STDOUT}${CLI_STDERR}"
		"/etc/mcrelay/config.json"
		"dumpconfig default config path"
	)
	run_cli(81 run)
	assert_contains(
		"${CLI_STDOUT}${CLI_STDERR}"
		"/etc/mcrelay/config.json"
		"default config path"
	)
endif()

expect_invalid()
expect_invalid_argument("extra" help run extra)
expect_invalid_argument("extra" dumpconfig extra)
expect_invalid_argument("--config=${missing_config}" dumpconfig "--config=${missing_config}")
expect_invalid_argument("-c${missing_config}" dumpconfig "-c${missing_config}")
expect_invalid_argument("extra" dumpconfig --config "${missing_config}" extra)
expect_invalid_argument("extra" run extra)
expect_invalid_argument("--config=${missing_config}" run "--config=${missing_config}")
expect_invalid_argument("-c${missing_config}" run "-c${missing_config}")
expect_invalid_argument("extra" run --config "${missing_config}" extra)
expect_invalid_argument("extra" version extra)

expect_invalid_message("Error: Unknown help topic \"unknown\"." "unknown help topic" help unknown)
expect_invalid_message("Error: Unknown command \"--version\"." "unknown command --version" --version)
expect_invalid_message("Error: Unknown command \"-v\"." "unknown command -v" -v)
expect_invalid_message("Error: Unknown command \"reload\"." "unknown command reload" reload)
expect_invalid_message("Error: Unknown command \"${missing_config}\"." "unknown command path" "${missing_config}")
expect_invalid_message("Error: Option -c requires a value." "dumpconfig missing value -c" dumpconfig -c)
expect_invalid_message("Error: Option --config requires a value." "dumpconfig missing value --config" dumpconfig --config)
expect_invalid_message("Error: Option -c requires a value." "missing value -c" run -c)
expect_invalid_message("Error: Option --config requires a value." "missing value --config" run --config)
expect_invalid_argument("/etc/mcrelay/config.json" version /etc/mcrelay/config.json)
expect_invalid_argument("--verbose" run --verbose)

function(expect_empty_config command flag)
	execute_process(
		COMMAND "${MCRELAY}" ${command} ${flag} ""
		RESULT_VARIABLE result
		OUTPUT_VARIABLE output
		ERROR_VARIABLE stderr
		TIMEOUT 5
	)
	if(NOT "${result}" STREQUAL "22")
		message(FATAL_ERROR
			"empty config path (${command} ${flag}): expected exit 22, got ${result}\n"
			"stdout:\n${output}\n"
			"stderr:\n${stderr}"
		)
	endif()
	assert_contains(
		"${stderr}"
		"Error: Configuration file path cannot be empty."
		"empty config path (${command} ${flag}) message"
	)
	assert_contains(
		"${stderr}"
		"Try '${program_name} help' for more information."
		"empty config path (${command} ${flag}) hint"
	)
endfunction()

expect_empty_config(dumpconfig -c)
expect_empty_config(dumpconfig --config)
expect_empty_config(run -c)
expect_empty_config(run --config)

set(inbound_config "${TEST_DIRECTORY}/cli-inbound.json")
set(inbound_log "${TEST_DIRECTORY}/cli-inbound-access.log")
file(REMOVE "${inbound_log}")
foreach(value IN ITEMS true false 0 1 null "\"true\"" "{}" "[]")
	file(WRITE "${inbound_config}" "{\"proxy\":[{\"vhost\":\"one\",\"address\":\"::1\"},{\"vhost\":\"two\",\"address\":\"::1\",\"happy_eyeballs\":${value}}]}")
	if(value STREQUAL "true" OR value STREQUAL "false")
		run_cli(0 dumpconfig -c "${inbound_config}")
		assert_contains("${CLI_STDOUT}" "HappyEyeballs\ttrue" "default address racing")
		assert_contains("${CLI_STDOUT}" "HappyEyeballs\t${value}" "explicit address racing")
	else()
		foreach(command dumpconfig run)
			run_cli(22 ${command} -c "${inbound_config}")
			assert_contains("${CLI_STDERR}" "proxy[1].happy_eyeballs" "invalid address racing")
		endforeach()
	endif()
endforeach()

set(refresh_proxy "{\"vhost\":\"one\",\"address\":\"backend.example\"}")
foreach(value IN ITEMS 0 1 null "\"true\"" "{}" "[]")
	file(WRITE "${inbound_config}" "{\"proxy\":[${refresh_proxy},{\"vhost\":\"bad\",\"srv_failover\":${value}}]}")
	foreach(command dumpconfig run)
		run_cli(22 ${command} -c "${inbound_config}")
		assert_contains("${CLI_STDERR}" "proxy[1].srv_failover" "invalid SRV failover before filtering")
	endforeach()
endforeach()
foreach(port IN ITEMS 0 25565)
	file(WRITE "${inbound_config}" "{\"proxy\":[${refresh_proxy},{\"vhost\":\"two\",\"address\":\"b\",\"port\":${port},\"srv_failover\":true}]}")
	run_cli(22 dumpconfig -c "${inbound_config}")
	assert_contains("${CLI_STDERR}" "proxy[1].srv_failover" "SRV failover with explicit port")
	assert_contains("${CLI_STDERR}" "Omit port" "SRV failover requires an SRV route")
endforeach()
file(WRITE "${inbound_config}" "{\"proxy\":[{\"vhost\":\"one\",\"address\":\"a\",\"port\":25565,\"srv_failover\":false}]}")
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "SRVFailover\tfalse" "explicit disabled SRV failover")
file(WRITE "${inbound_config}" "{\"proxy\":[{\"vhost\":\"one\",\"address\":\"a\",\"happy_eyeballs\":false,\"srv_failover\":true}]}")
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "SRVFailover\ttrue" "enabled SRV failover")
assert_contains("${CLI_STDOUT}" "HappyEyeballs\tfalse" "independent SRV and address switches")
file(WRITE "${inbound_config}" "{\"proxy\":[${refresh_proxy}]}")
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "SRVFailover\tfalse" "default SRV failover")
assert_contains("${CLI_STDOUT}" "[DNS_REFRESH]\nMode\t\toff\nActiveSeconds\t1800" "default refresh")
assert_contains("${CLI_STDOUT}" "DNSRefresh\toff" "default route refresh")
foreach(seconds IN ITEMS 60 86400)
	file(WRITE "${inbound_config}" "{\"dns_refresh\":{\"mode\":\"active\",\"active_seconds\":${seconds}},\"proxy\":[${refresh_proxy},{\"vhost\":\"two\",\"address\":\"b\",\"dns_refresh\":\"off\"}]}")
	run_cli(0 dumpconfig -c "${inbound_config}")
	assert_contains("${CLI_STDOUT}" "ActiveSeconds\t${seconds}" "refresh window")
	assert_contains("${CLI_STDOUT}" "DNSRefresh\tactive" "inherited route refresh")
	assert_contains("${CLI_STDOUT}" "DNSRefresh\toff" "explicit route override")
endforeach()
foreach(value IN ITEMS "null" "[]" "\"always\"" "{\"x\":1}" "{\"mode\":true}" "{\"mode\":\"Active\"}"
	"{\"active_seconds\":59}" "{\"active_seconds\":86401}" "{\"active_seconds\":60.5}" "{\"active_seconds\":\"60\"}"
	"{\"active_seconds\":1e1000}" "{\"active_seconds\":-1e1000}" "{\"active_seconds\":true}" "{\"active_seconds\":null}")
	file(WRITE "${inbound_config}" "{\"dns_refresh\":${value},\"proxy\":[${refresh_proxy}]}")
	run_cli(22 dumpconfig -c "${inbound_config}")
	assert_contains("${CLI_STDERR}" "dns_refresh" "invalid global refresh")
endforeach()
foreach(value IN ITEMS null true 1 "{}" "\"ALWAYS\"")
	file(WRITE "${inbound_config}" "{\"proxy\":[{\"vhost\":\"one\",\"address\":\"b\",\"dns_refresh\":${value}}]}")
	run_cli(22 dumpconfig -c "${inbound_config}")
	assert_contains("${CLI_STDERR}" "proxy[0].dns_refresh" "invalid route refresh")
endforeach()

function(expect_bad_outbound_version)
	foreach(command dumpconfig run)
		run_cli(22 ${command} -c "${inbound_config}")
		assert_contains("${CLI_STDERR}" "[CRIT] Invalid configuration entry \"proxy[1].pheader_version\". Expected the number 1 or 2" "outbound version diagnostic")
		if(EXISTS "${inbound_log}")
			message(FATAL_ERROR "${command} opened the access log for an invalid outbound version")
		endif()
	endforeach()
endfunction()
foreach(version IN ITEMS 2 0 3 1.5 null true "\"2\"")
	file(WRITE "${inbound_config}"
		"{\"log\":{\"filename\":\"${inbound_log}\"},\"proxy\":[{\"vhost\":\"one\",\"address\":\"::1\"},{\"vhost\":\"two\",\"address\":\"::1\",\"pheader\":false,\"pheader_version\":${version}}]}")
	if(version STREQUAL "2")
		run_cli(0 dumpconfig -c "${inbound_config}")
		assert_contains("${CLI_STDOUT}" "PHeader\t\tfalse\nPHeaderVersion\t2" "disabled output retains its configured version")
	else()
		expect_bad_outbound_version()
	endif()
endforeach()

# A missing address normally filters out this route. Its explicit version still has to validate.
foreach(version IN ITEMS 2 3)
	file(WRITE "${inbound_config}" "{\"log\":{\"filename\":\"${inbound_log}\"},\"proxy\":[{\"vhost\":\"kept.example\",\"address\":\"::1\"},{\"vhost\":\"missing.example\",\"pheader_version\":${version}}]}")
	if(version STREQUAL "2")
		run_cli(0 dumpconfig -c "${inbound_config}")
		assert_contains("${CLI_STDOUT}" "kept.example" "route with an address is retained")
		assert_not_contains("${CLI_STDOUT}" "missing.example" "route without an address is filtered out")
	else()
		expect_bad_outbound_version()
	endif()
endforeach()
function(write_inbound listen)
	file(WRITE "${inbound_config}" "{\"log\":{\"filename\":\"${inbound_log}\"},\"listen\":{${listen}},\"proxy\":[{\"vhost\":\"example\",\"address\":\"127.0.0.1\"}]}")
endfunction()
function(expect_bad_inbound listen field)
	write_inbound("${listen}")
	foreach(command dumpconfig run)
		run_cli(22 ${command} -c "${inbound_config}")
		assert_contains("${CLI_STDERR}" "[CRIT] Invalid configuration entry \"listen.${field}\". Expected" "${command} inbound diagnostic")
		assert_not_contains("${CLI_STDERR}" "will keep your old configurations" "${command} startup diagnostic")
		assert_not_contains("${CLI_STDOUT}" "[LISTEN]" "${command} invalid dump")
		if(EXISTS "${inbound_log}")
			message(FATAL_ERROR "${command} opened the configured access log during validation")
		endif()
	endforeach()
endfunction()
expect_bad_inbound([=["allow_proxy":1]=] "allow_proxy")
expect_bad_inbound([=["proxy_settings":null]=] "proxy_settings")
expect_bad_inbound([=["proxy_settings":{"trusted_source":[]}]=] "proxy_settings.trusted_source")
expect_bad_inbound([=["allow_proxy":true,"proxy_settings":{"version":1,"Trusted_Sources":[]}]=] "proxy_settings.Trusted_Sources")
expect_bad_inbound([=["proxy_settings":{"version":3}]=] "proxy_settings.version")
expect_bad_inbound([=["proxy_settings":{"version":1.5}]=] "proxy_settings.version")
expect_bad_inbound([=["proxy_settings":{"version":"1"}]=] "proxy_settings.version")
expect_bad_inbound([=["proxy_settings":{"untrusted_policy":"Accept"}]=] "proxy_settings.untrusted_policy")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":null}]=] "proxy_settings.trusted_sources")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["::1","localhost"]}]=] "proxy_settings.trusted_sources[1]")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":[false]}]=] "proxy_settings.trusted_sources[0]")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["::1","0:0:0:0:0:0:0:1"]}]=] "proxy_settings.trusted_sources[1]")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["127.0.0.1","::ffff:127.0.0.1"]}]=] "proxy_settings.trusted_sources[1]")
foreach(invalid IN ITEMS "192.0.2.0/33" "::/129" "192.0.2.7/24" "2001:db8::1/64" "::ffff:0:0/95" "localhost/24" "127.0.0.0/" "::/-1" "::/+1" "::/ 1" "::/1x" "::/1/2")
	expect_bad_inbound("\"proxy_settings\":{\"trusted_sources\":[\"::1\",\"${invalid}\"]}" "proxy_settings.trusted_sources[1]")
endforeach()
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["192.0.2.1/32","192.0.2.1"]}]=] "proxy_settings.trusted_sources[1]")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["::1","::1/128"]}]=] "proxy_settings.trusted_sources[1]")
expect_bad_inbound([=["proxy_settings":{"trusted_sources":["::ffff:192.0.2.128/121","192.0.2.128/25"]}]=] "proxy_settings.trusted_sources[1]")
write_inbound([=["proxy_settings":{"version":2,"trusted_sources":[],"untrusted_policy":"accept"}]=])
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "AllowProxy\tfalse\nProxyVersion\t2\nTrustedSources\t[]\nUntrustedPolicy\taccept" "disabled listener retains explicit settings")
write_inbound([=["allow_proxy":true,"proxy_settings":{"trusted_sources":["2001:0db8::1","192.0.2.1"],"untrusted_policy":"ignore"}]=])
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "AllowProxy\ttrue\nProxyVersion\t1\nTrustedSources\t[2001:0db8::1, 192.0.2.1]\nUntrustedPolicy\tignore" "explicit source list")
write_inbound([=["proxy_settings":{"trusted_sources":["192.0.2.0/24","192.0.2.1","2001:0db8::2","2001:db8::/64","0000:0000:0000:0000:0000:ffff:255.255.255.255/128"]}]=])
run_cli(0 dumpconfig -c "${inbound_config}")
assert_contains("${CLI_STDOUT}" "TrustedSources\t[192.0.2.0/24, 192.0.2.1, 2001:0db8::2, 2001:db8::/64, 0000:0000:0000:0000:0000:ffff:255.255.255.255/128]"
	"distinct overlapping rules and original CIDR spelling")
file(REMOVE "${hostname_config}" "${invalid_config}" "${valid_config}" "${inbound_config}")
