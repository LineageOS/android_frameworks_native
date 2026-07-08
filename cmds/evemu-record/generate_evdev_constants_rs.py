#!/usr/bin/env python3
#
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the 'License');
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an 'AS IS' BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Translates evdev constants and enumerations from the Linux Kernel headers into a
Rust source file containing the constants relevant to the evemu-record tool, as
well as maps from values to human-readable labels.

The genrule in the Android.bp file runs this automatically as part of the build,
passing in the relevant header files as command-line arguments, and places the
output in a file in the out/ directory. For testing, however, it can be run
manually:

    ./generate_evdev_constants_rs.py /usr/include/linux/input.h \\
        /usr/include/linux/input-event-codes.h
"""

import re
import sys

prop_map = {}
ev_map = {}
mt_tool_map = {}
key_map = {}
axis_maps = {
    'SYN': {},
    'KEY': key_map,
    'BTN': key_map,
    'REL': {},
    'ABS': {},
    'MSC': {},
    'SW': {},
    'LED': {},
    'SND': {},
    'REP': {},
    'FF': {},
    # EV_PWR doesn't seem to have any codes defined for it.
    'FF_STATUS': {},
}

r = re.compile(r'#define\s+(\S+)\s+((?:0x)?[\da-fA-F]+)\b')

for arg in sys.argv[1:]:
    with open(arg, 'r') as f:
        for line in f:
            m = r.match(line)
            if m is None:
                continue

            name = m.group(1)
            value = m.group(2)
            if name.startswith('INPUT_PROP_'):
                prop_map[name] = value
            elif name.startswith('EV_'):
                # EV_VERSION isn't an event type and doesn't fit in u16.
                if name != 'EV_VERSION':
                    ev_map[name] = value
            elif name.startswith('MT_TOOL_'):
                mt_tool_map[name] = value
            elif name.startswith('FF_STATUS_'):
                axis_maps['FF_STATUS'][name] = value
            else:
                prefix = name.split('_', maxsplit=1)[0]
                if prefix in axis_maps:
                    axis_maps[prefix][name] = value


def dump_labels(enum_name, value_map, key_type='u16'):
    entries = ', '.join(f'({value}, "{name}")'
                        for name, value in value_map.items())
    return f'''
    pub static ref {enum_name}_LABELS: HashMap<{key_type}, &'static str> = {{
        HashMap::from([{entries}])
    }};'''

print(f'''
use lazy_static::lazy_static;
use std::collections::HashMap;

// The …_MAX constants use literals in the headers, so use them and add 1
// instead of supporting parsing of the …_CNT macros.
pub const INPUT_PROP_CNT: usize = {prop_map['INPUT_PROP_MAX']} + 1;
pub const SYN_CNT: usize = {axis_maps['SYN']['SYN_MAX']} + 1;
pub const KEY_CNT: usize = {axis_maps['KEY']['KEY_MAX']} + 1;
pub const REL_CNT: usize = {axis_maps['REL']['REL_MAX']} + 1;
pub const ABS_CNT: usize = {axis_maps['ABS']['ABS_MAX']} + 1;
pub const MSC_CNT: usize = {axis_maps['MSC']['MSC_MAX']} + 1;
pub const SW_CNT: usize = {axis_maps['SW']['SW_MAX']} + 1;
pub const LED_CNT: usize = {axis_maps['LED']['LED_MAX']} + 1;
pub const SND_CNT: usize = {axis_maps['SND']['SND_MAX']} + 1;
pub const REP_CNT: usize = {axis_maps['REP']['REP_MAX']} + 1;

pub const SYN_DROPPED: u16 = {axis_maps['SYN']['SYN_DROPPED']};
pub const ABS_MT_TOOL_TYPE: u16 = {axis_maps['ABS']['ABS_MT_TOOL_TYPE']};

lazy_static! {{
    {dump_labels('INPUT_PROP', prop_map)}
    {dump_labels('EV', ev_map)}
    {dump_labels('SYN', axis_maps['SYN'])}
    {dump_labels('KEY', axis_maps['KEY'])}
    {dump_labels('REL', axis_maps['REL'])}
    {dump_labels('ABS', axis_maps['ABS'])}
    {dump_labels('MSC', axis_maps['MSC'])}
    {dump_labels('SW', axis_maps['SW'])}
    {dump_labels('LED', axis_maps['LED'])}
    {dump_labels('SND', axis_maps['SND'])}
    {dump_labels('REP', axis_maps['REP'])}
    {dump_labels('FF', axis_maps['FF'])}
    {dump_labels('FF_STATUS', axis_maps['FF_STATUS'])}
    {dump_labels('MT_TOOL', mt_tool_map, key_type='i32')}
}}
''')
