# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# pyright: reportUnusedCallResult=false, reportAny=false
# pyright: reportExplicitAny=false
import os
import unittest
from typing import Any, override

import VmTestUtils


class SurfaceFlingerProtoVmTest(unittest.TestCase):
    _layers: dict[str, dict[str, Any]] = {}

    @classmethod
    @override
    def setUpClass(cls) -> None:
        original_val, was_modified = VmTestUtils.setup_tracing_flag()
        cls.addClassCleanup(
            VmTestUtils.restore_tracing_flag, original_val, was_modified
        )

        trace_path = VmTestUtils.generate_trace()

        def _cleanup_trace() -> None:
            if os.path.exists(trace_path):
                os.remove(trace_path)

        cls.addClassCleanup(_cleanup_trace)

        cls._layers = VmTestUtils.load_layer_states(trace_path)

    def test_proto_vm_reconstruction(self) -> None:
        parent = self._layers["parent"]
        child = self._layers["child"]
        sibling = self._layers["sibling"]
        color = self._layers["color"]

        self.assertAlmostEqual(child["pos_x"], 50.0, delta=0.01)
        self.assertEqual(child["crop_r"], 190)
        self.assertAlmostEqual(child["alpha"], 0.5, delta=0.01)
        self.assertAlmostEqual(parent["req_dtdx"], -1.0, delta=0.01)
        self.assertEqual(sibling["parent"], child["layer_id"])
        self.assertEqual(sibling["z"], -5)
        self.assertTrue((child["flags"] & 0x01) != 0)
        self.assertEqual(child["size_w"], 300)
        self.assertAlmostEqual(color["color_r"], 0.1, delta=0.01)
        self.assertAlmostEqual(parent["corner_radius"], 15.0, delta=0.01)
        self.assertAlmostEqual(child["shadow_radius"], 25.0, delta=0.01)


if __name__ == "__main__":
    unittest.main()
