/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * While it may look strange to use package android.view.SurfaceControl here
 * (rather than android.gui as is more common), SurfaceControl and
 * SurfaceControl.Transaction are already defined as parcelables in
 * frameworks/base, so it's more convenient to align with the existing name here
 */

package android.view.SurfaceControl;

parcelable Transaction cpp_header "view/SurfaceControlTransaction.h" rust_type "gui_aidl_types_rs::SurfaceControlTransaction";