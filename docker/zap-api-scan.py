#!/usr/bin/env python
# Zed Attack Proxy (ZAP) and its related class files.
#
# ZAP is an HTTP/HTTPS proxy for assessing web application security.
#
# Copyright 2017 ZAP Development Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This script runs a full scan against an API defined by OpenAPI/Swagger, SOAP
# or GraphQL using ZAP.
#
# It can either be run 'standalone', in which case depends on
# https://pypi.python.org/pypi/zaproxy and Docker, or it can be run
# inside one of the ZAP docker containers. It automatically detects if it is
# running in docker so the parameters are the same.
#
# It currently support APIS defined by:
#	OpenAPI/Swagger URL
#	OpenAPI/Swagger file
#	SOAP URL
#	SOAP File
#	GraphQL URL
#	GraphQL File
# It will exit with codes of:
#	0:	Success
#	1:	At least 1 FAIL
#	2:	At least one WARN and no FAILs
#	3:	Any other failure
# By default all alerts found by ZAP will be treated as WARNings.
# You can use the -c or -u parameters to specify a configuration file to override
# this.
# You can generate a template configuration file using the -g parameter. You will
# then need to change 'WARN' to 'FAIL', 'INFO' or 'IGNORE' for the rules you want
# to be handled differently.
# You can also add your own messages for the rules by appending them after a tab
# at the end of each line.
# By default the active scan rules run are hardcoded in the API-Minimal.policy
# file but you can change them by supplying a configuration file with the rules
# you dont want to be run set to IGNORE.

from contextlib import ExitStack
import getopt
import json
import logging
import os
import os.path
import subprocess
import sys
import time
from datetime import datetime

from six.moves.urllib.parse import urljoin, urlparse
from zapv2 import ZAPv2
from zap_common import *
import zap_errors
from zap_errors import fail, log_error


class NoUrlsException(zap_errors.Categorised, Exception):
    category = zap_errors.TARGET

    pass


config_dict = {}
config_msg = {}
out_of_scope_dict = {}
min_level = 0

# Scan rules that aren't really relevant, e.g. the examples rules in the alpha set
ignore_scan_rules = ['-1', '50003', '60000', '60001']

# Scan rules that are being addressed
in_progress_issues = {}

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
# Hide "Starting new HTTP connection" messages
logging.getLogger("requests").setLevel(logging.WARNING)


def usage():
    print('Usage: zap-api-scan.py -t <target> -f <format> [options]')
    print('    -t target         target API definition, OpenAPI or SOAP, local file or URL, e.g. https://www.example.com/openapi.json')
    print('                      or target endpoint URL, GraphQL, e.g. https://www.example.com/graphql')
    print('    -f format         openapi, soap, or graphql')
    print('Options:')
    print('    -h                print this help message')
    print('    -c config_file    config file to use to INFO, IGNORE or FAIL warnings')
    print('    -u config_url     final HTTPS rule config URL (no redirects, 1 MiB, 30 seconds)')
    print('    -g gen_file       generate default config file(all rules set to WARN)')
    print('    -r report_html    file to write the full ZAP HTML report')
    print('    -w report_md      file to write the full ZAP Wiki(Markdown) report')
    print('    -x report_xml     file to write the full ZAP XML report')
    print('    -J report_json    file to write the full ZAP JSON document')
    print('    -a                include the alpha passive scan rules as well')
    print('    -d                show debug messages')
    print('    -P                specify listen port')
    print('    -D                delay in seconds to wait for passive scanning ')
    print('    -i                default rules not in the config file to INFO')
    print('    -I                do not return failure on warning')
    print('    -l level          minimum level to show: PASS, IGNORE, INFO, WARN or FAIL, use with -s to hide example URLs')
    print('    -n context_file   context file which will be loaded prior to scanning the target')
    print('    -p progress_file  progress file which specifies issues that are being addressed')
    print('    -s                short output format - dont show PASSes or example URLs')
    print('    -S                safe mode this will skip the active scan and perform a baseline scan')
    print('    -T                max time in minutes to wait for ZAP to start and the passive scan to run')
    print('    ZAP_JOB_TIMEOUT_SECONDS limits the owned ZAP job (default 3600 seconds, positive integers only).')
    print('    -U user           username to use for authenticated scans - must be defined in the given context file')
    print('    -O                the hostname or URL to override in the (remote) OpenAPI spec')
    print('    -z zap_options    ZAP command line options e.g. -z "-config aaa=bbb -config ccc=ddd"')
    print('    --hook            path to python file that define your custom hooks')
    print('    --schema          GraphQL schema location, URL or file, e.g. https://www.example.com/schema.graphqls')
    print('')
    print('For more details see https://www.zaproxy.org/docs/docker/api-scan/')


def get_script_engine(zap, wanted):
    available = list(map(lambda e: e.split(' : ')[1], zap.script.list_engines))
    found = list(filter(lambda e: e in available, wanted))

    if len(found) > 0:
       return found[0]

    return None


def main(argv):
    run_packaged_cli(__file__, argv, run, standalone=__name__ == "__main__")


def run(argv, resources, deadlines):
    with packaged_api_session(resources) as api_key:
        try:
            return _run_authenticated(argv, resources, deadlines, api_key)
        except (SystemExit, PackagedJobInterrupted):
            raise
        except BaseException as error:
            fail(zap_errors.report_failure(error))


def _run_authenticated(argv, resources, deadlines, api_key):

    global min_level
    global in_progress_issues
    cid = ''
    context_file = ''
    progress_file = ''
    config_file = ''
    config_url = ''
    generate = ''
    port = 0
    detailed_output = True
    report_html = ''
    report_md = ''
    report_xml = ''
    report_json = ''
    target = ''
    target_url = ''
    host_override = ''
    format = ''
    zap_alpha = False
    baseline = False
    info_unspecified = False
    base_dir = ''
    zap_ip = '127.0.0.1'
    zap_options = ''
    delay = 0
    timeout = 0
    ignore_warn = False
    hook_file = ''
    schema = ''
    schema_url = ''
    user = ''

    reset_assessment()
    pass_count = 0
    warn_count = 0
    fail_count = 0
    info_count = 0
    ignore_count = 0
    warn_inprog_count = 0
    fail_inprog_count = 0
    error_category = None

    try:
        opts, args = getopt.getopt(argv, "t:f:c:u:g:m:n:r:J:w:x:l:hdaijSp:sz:P:D:T:IO:U:", ["hook=", "schema="])
    except getopt.GetoptError as exc:
        log_error(zap_errors.USAGE, 'Invalid option %s: %s', exc.opt, exc.msg)
        usage()
        fail(zap_errors.USAGE)

    for opt, arg in opts:
        if opt == '-h':
            usage()
            sys.exit(0)
        elif opt == '-t':
            target = arg
            logging.debug('Target: ' + target)
        elif opt == '-f':
            format = arg
        elif opt == '-c':
            config_file = arg
        elif opt == '-u':
            config_url = arg
        elif opt == '-g':
            generate = arg
        elif opt == '-d':
            logging.getLogger().setLevel(logging.DEBUG)
        elif opt == '-P':
            port = int_option(opt, arg, MAX_PORT)
        elif opt == '-D':
            delay = int_option(opt, arg, MAX_OPTION_SECONDS)
        elif opt == '-n':
            context_file = arg
        elif opt == '-p':
            progress_file = arg
        elif opt == '-r':
            report_html = arg
        elif opt == '-J':
            report_json = arg
        elif opt == '-w':
            report_md = arg
        elif opt == '-x':
            report_xml = arg
        elif opt == '-a':
            zap_alpha = True
        elif opt == '-i':
            info_unspecified = True
        elif opt == '-I':
            ignore_warn = True
        elif opt == '-l':
            try:
                min_level = zap_conf_lvls.index(arg)
            except ValueError:
                log_error(zap_errors.USAGE, 'Level must be one of %s', zap_conf_lvls)
                usage()
                fail(zap_errors.USAGE)
        elif opt == '-z':
            zap_options = arg
            split_zap_options(zap_options)
        elif opt == '-s':
            detailed_output = False
        elif opt == '-S':
            baseline = True
        elif opt == '-T':
            timeout = int_option(opt, arg, MAX_OPTION_MINUTES)
        elif opt == '-O':
            host_override = arg
        elif opt == '-U':
            user = arg
        elif opt == '--hook':
            hook_file = arg
        elif opt == '--schema':
            schema = arg
            logging.debug('Schema: ' + schema)

    check_zap_client_version()

    load_custom_hooks(hook_file)
    trigger_hook('cli_opts', opts)

    # Check target supplied and ok
    if len(target) == 0:
        usage()
        fail(zap_errors.USAGE, 'A target is required. Use -t.')
    if format != 'openapi' and format != 'soap' and format != 'graphql':
        log_error(zap_errors.USAGE, 'Format must be either \'openapi\', \'soap\', or \'graphql\'')
        usage()
        fail(zap_errors.USAGE)

    if "-silent" in zap_options and zap_alpha:
        fail(zap_errors.USAGE, 'You cannot use the \'-a\' option with the ZAP \'-silent\' option')

    if running_in_docker():
        base_dir = '/zap/wrk/'
        if config_file or generate or report_html or report_xml or report_json or report_md or progress_file or context_file:
            # Check directory has been mounted
            if not os.path.exists(base_dir):
                log_error(zap_errors.ENVIRONMENT,
                          'A file based option has been specified but the directory \'/zap/wrk\' is not mounted')
                usage()
                fail(zap_errors.ENVIRONMENT)

    if user and not context_file:
        log_error(zap_errors.USAGE, 'A context file must be specified (and include the user) if the user option is selected')
        usage()
        fail(zap_errors.USAGE)

    target_file = ''
    if target.startswith('http://') or target.startswith('https://'):
        require_target_host(target)
        target_url = target
    elif format == 'graphql':
        log_error(zap_errors.USAGE, 'Target must start with \'http://\' or \'https://\' and be a valid GraphQL endpoint.')
        usage()
        fail(zap_errors.USAGE)
    else:
        # assume its a file
        target_file = os.path.join(base_dir, target)
        if not os.path.exists(target_file):
            log_error(zap_errors.CONFIG, 'Target must either start with \'http://\' or \'https://\' or be a local file. '
                      'File does not exist: %s', target_file)
            usage()
            fail(zap_errors.CONFIG)

    schema_file = ''
    if schema and format == 'graphql':
        if schema.startswith('http://') or schema.startswith('https://'):
            schema_url = schema
        else:
            # assume its a file
            schema_file = os.path.join(base_dir, schema)

            if not os.path.exists(schema_file):
                log_error(zap_errors.CONFIG, 'GraphQL schema must either start with \'http://\' or \'https://\' '
                          'or be a local file. File does not exist: %s', schema_file)
                usage()
                fail(zap_errors.CONFIG)

    # Choose a random 'ephemeral' port and check its available if it wasn't specified with -P option
    if port == 0:
        port = get_free_port()

    logging.debug('Using port: ' + str(port))

    if config_file:
        # load config file from filestore
        config_file = os.path.join(base_dir, config_file)
        try:
            load_config_file(config_file, config_dict, config_msg, out_of_scope_dict)
        except (OSError, ValueError) as e:
            fail(zap_errors.CONFIG, 'Failed to load config file %s: %s', config_file, e)
    elif config_url:
        try:
            load_remote_config(config_url, config_dict, config_msg, out_of_scope_dict)
        except RuleConfigError as error:
            fail(zap_errors.CONFIG, str(error))

    if progress_file:
        # load progress file from filestore
        load_progress_file(os.path.join(base_dir, progress_file), in_progress_issues)

    deadlines.enter_context(packaged_job_deadline(packaged_job_seconds()))
    report_mode()
    if running_in_docker():
        try:
            params = ['-config', 'stats.pkg.apiscan-api=1']

            if "-silent" not in zap_options:
                params.append('-addonupdate')
                # In case we're running in the stable container
                params.extend(['-addoninstall', 'pscanrulesBeta'])

                if zap_alpha:
                    params.extend(['-addoninstall', 'pscanrulesAlpha'])

            params.extend(ptk_browser_params(zap_options, client_spider_option=None))
            add_zap_options(params, zap_options)

            process = start_zap_in_own_session(port, params)
            resources.callback(stop_zap_process_group, process)

        except OSError as err:
            fail(zap_errors.START, 'Failed to start ZAP: %s', err)

    else:
        # Not running in docker, so start one
        params = ['-config', 'stats.pkg.apiscan-api=1']

        if "-silent" not in zap_options:
            params.append('-addonupdate')

            if (zap_alpha):
                params.extend(['-addoninstall', 'pscanrulesAlpha'])

        ptk_browser_params(zap_options, local=False, client_spider_option=None)
        add_zap_options(params, zap_options)

        try:
            snapshot = resources.enter_context(staged_docker_context(context_file))
            cid = start_docker_zap(STANDALONE_ZAP_IMAGE, port, params, snapshot)
            if context_file:
                context_file = STANDALONE_CONTEXT_PATH

            # Copy across the files that may not be in all of the docker images
            try:
                cp_to_docker(cid, 'policies/API-Minimal.policy', '/home/zap/.ZAP_D/')
                if target_file:
                    cp_to_docker(cid, target_file, '/zap/')

            except OSError as err:
                fail(zap_errors.ENVIRONMENT, 'Failed to copy one of the required files into the container: %s', err)

        except OSError as err:
            fail(zap_errors.ENVIRONMENT, 'Failed to prepare or start the Docker container: %s', err)

    try:
        zap = ZAPv2(apikey=api_key, proxies={'http': 'http://' + zap_ip + ':' + str(port), 'https': 'http://' + zap_ip + ':' + str(port)})

        wait_for_zap_start(zap, timeout * 60)
        trigger_hook('zap_started', zap, target)

        # Make suitable performance tweaks for running in this environment
        zap_tune(zap)
        trigger_hook('zap_tuned', zap)

        if context_file:
            # handle the context file, cant use base_dir as it might not have been set up
            if zap_import_context(zap, os.path.join('/zap/wrk/', context_file)) is None:
                raise UserInputException('The requested context could not be loaded.')
            if (user):
                zap_set_scan_user(zap, user)

        # Enable scripts
        script_engine = get_script_engine(zap, ['Oracle Nashorn', 'Graal.js'])
        zap.script.load('AlertOnHttpResponseCodeErrors.js', 'httpsender', script_engine, '/home/zap/.ZAP_D/scripts/scripts/httpsender/AlertOnHttpResponseCodeErrors.js')
        zap.script.enable('AlertOnHttpResponseCodeErrors.js')
        zap.script.load('AlertOnUnexpectedContentTypes.js', 'httpsender', script_engine, '/home/zap/.ZAP_D/scripts/scripts/httpsender/AlertOnUnexpectedContentTypes.js')
        zap.script.enable('AlertOnUnexpectedContentTypes.js')

        # Import the API defn
        if format == 'openapi':
            trigger_hook('importing_openapi', target_url, target_file)
            if target_url:
                logging.debug('Import OpenAPI URL ' + target_url)
                res = zap.openapi.import_url(target, host_override)
                urls = zap.core.urls()
            else:
                logging.debug('Import OpenAPI File ' + target_file)
                res = zap.openapi.import_file(target_file, host_override)
                urls = zap.core.urls()
                if len(urls) > 0:
                    # Choose the first one - will be striping off the path below
                    target = urls[0]
                    logging.debug('Using target from imported file: {0}'.format(target))

            if host_override:
                if urlparse(host_override).scheme:
                    target = host_override
                else:
                    target = urljoin(target, '//' + host_override)
                logging.info(
                    'Using override, new target: {0}'.format(target))
            logging.info('Number of Imported URLs: ' + str(len(urls)))
        elif format == 'soap':
            trigger_hook('importing_soap', target_url, target_file)
            if target_url:
                logging.debug('Import SOAP URL ' + target_url)
                res = zap._request(zap.base + 'soap/action/importUrl/', {'url':target})
                urls = zap.core.urls()
            else:
                logging.debug('Import SOAP File ' + target_file)
                res = zap._request(zap.base + 'soap/action/importFile/', {'file': target_file})
                urls = zap.core.urls()
                if len(urls) > 0:
                    # Choose the first one - will be striping off the path below
                    target = urls[0]
                    logging.debug('Using target from imported file: {0}'.format(target))
            logging.info('Number of Imported URLs: ' + str(len(urls)))
        elif format == 'graphql':
            trigger_hook('importing_graphql', target, schema)
            logging.debug('GraphQL Endpoint URL ' + target)
            logging.info('Begin sending GraphQL requests...')
            if schema:
                logging.debug('Import GraphQL Schema ' + schema)
                res = zap.graphql.import_file(target, schema_file) if schema_file else zap.graphql.import_url(target, schema_url)
            else:
                res = zap.graphql.import_url(target)
            logging.info('About ' + str(zap.core.number_of_messages()) + ' requests sent.')
            urls = zap.core.urls()

        logging.debug('Import warnings: ' + str(res))

        if len(urls) == 0:
            # No point continue, there's nothing to scan.
            raise NoUrlsException('Failed to import any URLs from the API definition.')

        if target.count('/') > 2:
            old_target = target
            # The url can include a valid path, but always reset to scan the host
            target = target[0:target.index('/', 8)+1]
            logging.debug('Normalised target from {0} to {1}'.format(old_target, target))

        # Wait for a delay if specified with -D option
        if (delay):
            start_scan = datetime.now()
            while (datetime.now() - start_scan).total_seconds() < delay:
                time.sleep(5)
                logging.debug('Delay active scan ' + str(delay - int((datetime.now() - start_scan).total_seconds())) + ' seconds')

        # Set up the scan policy
        scan_policy = 'API-Minimal'
        if config_dict:
            # They have supplied a config file, use this to define the ascan rules
            # Use the default one as the script might not have write access to the one just copied across
            scan_policy = 'Default Policy'
            zap.ascan.enable_all_scanners(scanpolicyname=scan_policy)
            for scanner, state in config_dict.items():
                if state == 'IGNORE':
                    # Dont bother checking the result - this will fail for pscan rules
                    zap.ascan.set_scanner_alert_threshold(id=scanner, alertthreshold='OFF', scanpolicyname=scan_policy)

        if not baseline:
            zap_active_scan(zap, target, scan_policy)

        zap_wait_for_passive_scan(zap, timeout * 60)

        # Print out a count of the number of urls
        num_urls = zap_target_url_count(zap, target)
        if num_urls == 0:
            zap_errors.log_warning(zap_errors.TARGET, 'No URLs found - is the target URL accessible? '
                                   'Local services may not be accessible from the Docker container')
        else:
            if detailed_output:
                print('Total of ' + str(num_urls) + ' URLs for the target in this session')

            alert_dict = zap_get_alerts(zap, target, ignore_scan_rules, out_of_scope_dict)

            all_ascan_rules = zap.ascan.scanners('Default Policy')
            all_pscan_rules = zap.pscan.scanners
            all_dict = {}
            for rule in all_pscan_rules:
                plugin_id = rule.get('id')
                if plugin_id in ignore_scan_rules:
                    continue
                all_dict[plugin_id] = rule.get('name') + ' - Passive/' + rule.get('quality')
            for rule in all_ascan_rules:
                plugin_id = rule.get('id')
                if plugin_id in ignore_scan_rules:
                    continue
                all_dict[plugin_id] = rule.get('name') + ' - Active/' + rule.get('quality')

            if generate:
                # Create the config file
                with publish_wrapper_output(os.path.join(base_dir, generate), 'w') as f:
                    f.write('# zap-api-scan rule configuration file\n')
                    f.write('# Change WARN to IGNORE to ignore rule or FAIL to fail if rule matches\n')
                    f.write('# Active scan rules set to IGNORE will not be run which will speed up the scan\n')
                    f.write('# Only the rule identifiers are used - the names are just for info\n')
                    f.write('# You can add your own messages to each rule by appending them after a tab on each line.\n')
                    for key, rule in sorted(all_dict.items()):
                        f.write(key + '\tWARN\t(' + rule + ')\n')

            # print out the passing rules
            pass_dict = {}
            for rule in all_pscan_rules:
                plugin_id = rule.get('id')
                if plugin_id in ignore_scan_rules:
                    continue
                if plugin_id not in alert_dict:
                    pass_dict[plugin_id] = rule.get('name')
            for rule in all_ascan_rules:
                plugin_id = rule.get('id')
                if plugin_id in ignore_scan_rules:
                    continue
                if plugin_id not in alert_dict and not(plugin_id in config_dict and config_dict[plugin_id] == 'IGNORE'):
                    pass_dict[plugin_id] = rule.get('name')

            take_incomplete_rules(pass_dict)

            if min_level == zap_conf_lvls.index("PASS") and detailed_output:
                for key, rule in sorted(pass_dict.items()):
                    print('PASS: ' + rule + ' [' + key + ']')

            pass_count = len(pass_dict)

            if detailed_output:
                # print out the ignored ascan rules(there will be no alerts for these as they were not run)
                for rule in all_ascan_rules:
                    plugin_id = rule.get('id')
                    if plugin_id in ignore_scan_rules:
                        continue
                    if plugin_id in config_dict and config_dict[plugin_id] == 'IGNORE':
                        print('SKIP: ' + rule.get('name') + ' [' + plugin_id + ']')

            # print out the ignored rules
            ignore_count, not_used = print_rules(zap, alert_dict, 'IGNORE', config_dict, config_msg, min_level,
                inc_ignore_rules, True, detailed_output, {})

            # print out the info rules
            info_count, not_used = print_rules(zap, alert_dict, 'INFO', config_dict, config_msg, min_level,
                inc_info_rules, info_unspecified, detailed_output, in_progress_issues)

            # print out the warning rules
            warn_count, warn_inprog_count = print_rules(zap, alert_dict, 'WARN', config_dict, config_msg, min_level,
                inc_warn_rules, not info_unspecified, detailed_output, in_progress_issues)

            # print out the failing rules
            fail_count, fail_inprog_count = print_rules(zap, alert_dict, 'FAIL', config_dict, config_msg, min_level,
                inc_fail_rules, True, detailed_output, in_progress_issues)

            if report_html:
                # Save the report
                write_report(os.path.join(base_dir, report_html), zap.core.htmlreport())

            if report_json:
                # Save the report
                write_report(os.path.join(base_dir, report_json), zap.core.jsonreport())

            if report_md:
                # Save the report
                write_report(os.path.join(base_dir, report_md), zap.core.mdreport())

            if report_xml:
                # Save the report
                write_report(os.path.join(base_dir, report_xml), zap.core.xmlreport())

            print('FAIL-NEW: ' + str(fail_count) + '\tFAIL-INPROG: ' + str(fail_inprog_count) +
                '\tWARN-NEW: ' + str(warn_count) + '\tWARN-INPROG: ' + str(warn_inprog_count) +
                '\tINFO: ' + str(info_count) + '\tIGNORE: ' + str(ignore_count) + '\tPASS: ' + str(pass_count))
            print_assessment()

        trigger_hook('zap_pre_shutdown', zap)
        # Stop ZAP
        zap.core.shutdown()

    except PackagedJobInterrupted:
        raise

    except BaseException as error:
        error_category = zap_errors.report_failure(error)
        if not isinstance(error, UserInputException):
            dump_log_file(cid)

    trigger_hook('pre_exit', fail_count, warn_count, pass_count)

    if error_category:
        fail(error_category)
    elif fail_count > 0:
        sys.exit(1)
    elif (not ignore_warn) and warn_count > 0:
        sys.exit(2)
    elif pass_count > 0:
        sys.exit(0)
    else:
        fail(zap_errors.TARGET, 'No rule passed, warned or failed. Check that the target is reachable and in scope.')


if __name__ == "__main__":
    main(sys.argv[1:])
