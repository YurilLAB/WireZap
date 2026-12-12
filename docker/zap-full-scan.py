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

# This script runs a full scan against a target URL using ZAP
#
# It can either be run 'standalone', in which case depends on
# https://pypi.python.org/pypi/zaproxy and Docker, or it can be run
# inside one of the ZAP docker containers. It automatically detects if it is
# running in docker so the parameters are the same.
#
# By default it will spider the target URL with no time limit, but you can change
# that via the -m parameter.
# It will then perform an active scan of all of the URLs found by the spider.
# This may take a significant amount of time.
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
# By default all of the active scan rules run but you can prevent rules from
# running by supplying a configuration file with the rules set to IGNORE.

from contextlib import ExitStack
import getopt
import json
import logging
import os
import os.path
import sys
import time
from datetime import datetime
from zapv2 import ZAPv2
from zap_common import *
import zap_errors
from zap_errors import fail, log_error


config_dict = {}
config_msg = {}
out_of_scope_dict = {}
min_level = 0

# Scan rules that aren't really relevant, e.g. the examples rules in the alpha set
ignore_scan_rules = ['-1', '50003', '60000', '60001', '60100', '60101']

# Scan rules that are being addressed
in_progress_issues = {}

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
# Hide "Starting new HTTP connection" messages
logging.getLogger("requests").setLevel(logging.WARNING)


def usage():
    print('Usage: zap-full-scan.py -t <target> [options]')
    print('    -t target         target URL including the protocol, e.g. https://www.example.com')
    print('Options:')
    print('    -h                print this help message')
    print('    -c config_file    config file to use to INFO, IGNORE or FAIL warnings')
    print('    -u config_url     final HTTPS rule config URL (no redirects, 1 MiB, 30 seconds)')
    print('    -g gen_file       generate default config file(all rules set to WARN)')
    print('    -m mins           the number of minutes to spider for (defaults to no limit)')
    print('    -r report_html    file to write the full ZAP HTML report')
    print('    -w report_md      file to write the full ZAP Wiki(Markdown) report')
    print('    -x report_xml     file to write the full ZAP XML report')
    print('    -J report_json    file to write the full ZAP JSON document')
    print('    -a                include the alpha active and passive scan rules as well')
    print('    -d                show debug messages')
    print('    -P                specify listen port')
    print('    -D                delay in seconds to wait for passive scanning ')
    print('    -i                default rules not in the config file to INFO')
    print('    -I                do not return failure on warning')
    print('    -j                use the modern spider in addition to the traditional one (default: Client spider)')
    print('    -l level          minimum level to show: PASS, IGNORE, INFO, WARN or FAIL, use with -s to hide example URLs')
    print('    -n context_file   load a context and start at the supplied target path')
    print('                      without a context, the legacy scan starts at the site root')
    print('    -p progress_file  progress file which specifies issues that are being addressed')
    print('    -s                short output format - dont show PASSes or example URLs')
    print('    -T                max time in minutes to wait for ZAP to start and the passive scan to run')
    print('    ZAP_JOB_TIMEOUT_SECONDS limits the owned ZAP job (default 3600 seconds, positive integers only).')
    print('    -U user           username to use for authenticated scans - must be defined in the given context file')
    print('    -z zap_options    ZAP command line options e.g. -z "-config aaa=bbb -config ccc=ddd"')
    print('    --hook            path to python file that define your custom hooks')
    print('    --ajax-spider     use the Ajax spider instead of the Client spider when -j is specified')
    print('    --client-spider   use the Client spider when -j is specified (default)')
    print('')
    print('For more details see https://www.zaproxy.org/docs/docker/full-scan/')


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
    mins = 0
    generate = ''
    port = 0
    detailed_output = True
    report_html = ''
    report_md = ''
    report_xml = ''
    report_json = ''
    target = ''
    zap_alpha = False
    info_unspecified = False
    ajax = False
    ajax_spider = False
    base_dir = ''
    zap_ip = '127.0.0.1'
    zap_options = ''
    delay = 0
    timeout = 0
    ignore_warn = False
    hook_file = ''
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
        opts, args = getopt.getopt(argv, "t:c:u:g:m:n:r:J:w:x:l:hdaijp:sz:P:D:T:IU:", ["hook=", "ajax-spider", "client-spider"])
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
        elif opt == '-c':
            config_file = arg
        elif opt == '-u':
            config_url = arg
        elif opt == '-g':
            generate = arg
        elif opt == '-d':
            logging.getLogger().setLevel(logging.DEBUG)
        elif opt == '-m':
            mins = int_option(opt, arg, MAX_OPTION_MINUTES)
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
        elif opt == '-j':
            ajax = True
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
        elif opt == '-T':
            timeout = int_option(opt, arg, MAX_OPTION_MINUTES)
        elif opt == '-U':
            user = arg
        elif opt == '--hook':
            hook_file = arg
        elif opt == '--ajax-spider':
            ajax_spider = True
        elif opt == '--client-spider':
            ajax_spider = False

    check_zap_client_version()

    load_custom_hooks(hook_file)
    trigger_hook('cli_opts', opts)

    # Check target supplied and ok
    if len(target) == 0:
        usage()
        fail(zap_errors.USAGE, 'A target is required. Use -t.')

    if not (target.startswith('http://') or target.startswith('https://')):
        log_error(zap_errors.USAGE, 'Target must start with \'http://\' or \'https://\'')
        usage()
        fail(zap_errors.USAGE)
    require_target_host(target)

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

    install_options = []
    if "-silent" not in zap_options:
        # In case we're running in the stable container
        install_options = ['-addonupdate', '-addoninstall', 'pscanrulesBeta', '-addoninstall', 'ascanrulesBeta']
        if zap_alpha:
            install_options.extend(['-addoninstall', 'pscanrulesAlpha', '-addoninstall', 'ascanrulesAlpha'])

    deadlines.enter_context(packaged_job_deadline(packaged_job_seconds()))
    report_mode()
    if running_in_docker():
        try:
            params = ['-config', 'spider.maxDuration=' + str(mins), '-config', 'stats.pkg.fullscan-api=1']
            params.extend(install_options)
            params.extend(ptk_browser_params(zap_options, client_spider_option='-j'))
            add_zap_options(params, zap_options)

            process = start_zap_in_own_session(port, params)
            resources.callback(stop_zap_process_group, process)

        except OSError as err:
            fail(zap_errors.START, 'Failed to start ZAP: %s', err)

    else:
        # Not running in docker, so start one
        params = ['-config', 'spider.maxDuration=' + str(mins), '-config', 'stats.pkg.fullscan-api=1']
        params.extend(install_options)
        ptk_browser_params(zap_options, local=False, client_spider_option='-j')
        add_zap_options(params, zap_options)

        try:
            snapshot = resources.enter_context(staged_docker_context(context_file))
            cid = start_docker_zap(STANDALONE_ZAP_IMAGE, port, params, snapshot)
            if context_file:
                context_file = STANDALONE_CONTEXT_PATH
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
        else:
            zap_access_target(zap, target)
            if target.count('/') > 2:
                # Without an explicit context these legacy scripts start at the site root.
                target = target[0:target.index('/', 8)+1]

        time.sleep(2)

        # Spider target
        zap_spider(zap, target)

        if (ajax):
            if ajax_spider:
                zap_ajax_spider(zap, target, mins)
            else:
                zap_client_spider(zap, target, mins)

        if (delay):
            start_scan = datetime.now()
            while (datetime.now() - start_scan).total_seconds() < delay:
                time.sleep(5)
                logging.debug('Delay active scan ' + str(delay - int((datetime.now() - start_scan).total_seconds())) + ' seconds')

        # Set up the scan policy
        scan_policy = 'Default Policy'
        if config_dict:
            # They have supplied a config file, use this to define the ascan rules
            zap.ascan.enable_all_scanners(scanpolicyname=scan_policy)
            for scanner, state in config_dict.items():
                if state == 'IGNORE':
                    # Dont bother checking the result - this will fail for pscan rules
                    zap.ascan.set_scanner_alert_threshold(id=scanner, alertthreshold='OFF', scanpolicyname=scan_policy)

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
                    f.write('# zap-full-scan rule configuration file\n')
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
