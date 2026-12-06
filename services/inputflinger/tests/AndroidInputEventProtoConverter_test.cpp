/*
 * Copyright 2025 The Android Open Source Project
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

#include "../trace/AndroidInputEventProtoConverter.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <linux/input-event-codes.h>

#include <android/tracing/frameworks_native_trace_packet.pbzero.h>
#include <android/tracing/winscope/android_input_event.pbzero.h>
#include <input/InputDevice.h>
#include <perfetto/protozero/scattered_heap_buffer.h>

#include <frameworks/native/tracing/frameworks_native_trace_packet.pb.h>
#include <frameworks/native/tracing/winscope/android_input_event.pb.h>

#include <vector>

#include "InputTracingBackendInterface.h"

namespace android::inputdispatcher::trace {

namespace {

using testing::_;
using testing::ElementsAre;
using testing::Pair;
using testing::Return;

using input_trace::AndroidInputEventProtoConverter;
using input_trace::TracedKeyEvent;
using input_trace::TracedMotionEvent;
using input_trace::WindowDispatchArgs;

using TestProtoConverter = AndroidInputEventProtoConverter<
        com::android::internal::pbzero::AndroidMotionEvent,
        com::android::internal::pbzero::AndroidKeyEvent,
        com::android::internal::pbzero::AndroidWindowInputDispatchEvent,
        com::android::internal::pbzero::EvdevEvent,
        perfetto_proto::AndroidInputEventConfig::Decoder>;

/**
 * Convert a pbzero message written into a HeapBuffered wrapper to its corresponding Lite proto.
 *
 * We cannot use Lite protos directly in the AndroidInputEventProtoConverter templates because
 * of API discrepancies between pbzero (which uses write-only builder methods returning pointers,
 * e.g., set_device(), and iterates using raw decoders) and Protobuf Lite (which uses
 * mutable_device() and accesses fields directly).
 */
template <typename LiteProto, typename PbzeroProto>
LiteProto convertToLiteProto(protozero::HeapBuffered<PbzeroProto>& message) {
    std::vector<uint8_t> serialized = message.SerializeAsArray();
    LiteProto proto;
    if (!proto.ParseFromArray(serialized.data(), serialized.size())) {
        ADD_FAILURE() << "Failed to parse serialized proto";
    }
    return proto;
}

MATCHER_P2(IsAxisValue, axis, value, "AxisValue proto with specified axis code and value") {
    return arg.axis() == axis && arg.value() == value;
}

MATCHER_P(IsRedactedAxisValue, axis,
          "AxisValue proto with specified axis code and redacted value") {
    return arg.axis() == axis && !arg.has_value();
}

TEST(AndroidInputEventProtoConverterTest, ToProtoMotionEvent) {
    TracedMotionEvent event{};
    event.id = 1;
    event.eventTime = 2;
    event.downTime = 3;
    event.source = AINPUT_SOURCE_MOUSE;
    event.action = AMOTION_EVENT_ACTION_BUTTON_PRESS;
    event.deviceId = 4;
    event.displayId = ui::LogicalDisplayId(5);
    event.classification = MotionClassification::PINCH;
    event.flags = MotionFlag::CANCELED;
    event.policyFlags = ftl::Flags<PolicyFlag>(7);
    event.buttonState = 8;
    event.actionButton = 9;
    event.xCursorPosition = 10.0f;
    event.yCursorPosition = 11.0f;
    event.metaState = 12;
    event.xPrecision = 13.0f;
    event.yPrecision = 14.0f;
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 15,
            .toolType = ToolType::MOUSE,
    });
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 16,
            .toolType = ToolType::FINGER,
    });
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 17.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 18.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 19.0f);
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 20.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 21.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 22.0f);

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidMotionEvent> message;
    TestProtoConverter::toProtoMotionEvent(event, *message.get(), /*isRedacted=*/false);
    com::android::internal::AndroidMotionEvent proto =
            convertToLiteProto<com::android::internal::AndroidMotionEvent>(message);

    EXPECT_EQ(proto.event_id(), 1u);
    EXPECT_EQ(proto.event_time_nanos(), 2);
    EXPECT_EQ(proto.down_time_nanos(), 3);
    EXPECT_EQ(proto.source(), AINPUT_SOURCE_MOUSE);
    EXPECT_EQ(proto.action(), AMOTION_EVENT_ACTION_BUTTON_PRESS);
    EXPECT_EQ(proto.device_id(), 4);
    EXPECT_EQ(proto.display_id(), 5);
    EXPECT_EQ(proto.classification(), static_cast<int32_t>(AMOTION_EVENT_CLASSIFICATION_PINCH));
    EXPECT_EQ(proto.flags(), ftl::Flags<MotionFlag>(MotionFlag::CANCELED).get());
    EXPECT_EQ(proto.policy_flags(), 7u);
    EXPECT_EQ(proto.button_state(), 8u);
    EXPECT_EQ(proto.action_button(), 9);
    EXPECT_EQ(proto.cursor_position_x(), 10.0f);
    EXPECT_EQ(proto.cursor_position_y(), 11.0f);
    EXPECT_EQ(proto.meta_state(), 12u);
    EXPECT_EQ(proto.precision_x(), 13.0f);
    EXPECT_EQ(proto.precision_y(), 14.0f);

    ASSERT_EQ(proto.pointer_size(), 2);

    const com::android::internal::AndroidMotionEvent_Pointer& pointer1 = proto.pointer(0);
    EXPECT_EQ(pointer1.pointer_id(), 15);
    EXPECT_EQ(pointer1.tool_type(), AMOTION_EVENT_TOOL_TYPE_MOUSE);
    ASSERT_EQ(pointer1.axis_value_size(), 3);
    EXPECT_THAT(pointer1.axis_value(0), IsAxisValue(AMOTION_EVENT_AXIS_X, 17.0f));
    EXPECT_THAT(pointer1.axis_value(1), IsAxisValue(AMOTION_EVENT_AXIS_Y, 18.0f));
    EXPECT_THAT(pointer1.axis_value(2), IsAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 19.0f));

    const com::android::internal::AndroidMotionEvent_Pointer& pointer2 = proto.pointer(1);
    EXPECT_EQ(pointer2.pointer_id(), 16);
    EXPECT_EQ(pointer2.tool_type(), AMOTION_EVENT_TOOL_TYPE_FINGER);
    ASSERT_EQ(pointer2.axis_value_size(), 3);
    EXPECT_THAT(pointer2.axis_value(0), IsAxisValue(AMOTION_EVENT_AXIS_X, 20.0f));
    EXPECT_THAT(pointer2.axis_value(1), IsAxisValue(AMOTION_EVENT_AXIS_Y, 21.0f));
    EXPECT_THAT(pointer2.axis_value(2), IsAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 22.0f));
}

TEST(AndroidInputEventProtoConverterTest, ToProtoMotionEvent_Redacted) {
    TracedMotionEvent event{};
    event.id = 1;
    event.eventTime = 2;
    event.downTime = 3;
    event.source = AINPUT_SOURCE_MOUSE;
    event.action = AMOTION_EVENT_ACTION_BUTTON_PRESS;
    event.deviceId = 4;
    event.displayId = ui::LogicalDisplayId(5);
    event.classification = MotionClassification::PINCH;
    event.flags = MotionFlag::CANCELED;
    event.policyFlags = ftl::Flags<PolicyFlag>(7);
    event.buttonState = 8;
    event.actionButton = 9;
    event.xCursorPosition = 10.0f;
    event.yCursorPosition = 11.0f;
    event.metaState = 12;
    event.xPrecision = 13.0f;
    event.yPrecision = 14.0f;
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 15,
            .toolType = ToolType::MOUSE,
    });
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 16,
            .toolType = ToolType::FINGER,
    });
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 17.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 18.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 19.0f);
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 20.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 21.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 22.0f);

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidMotionEvent> message;
    TestProtoConverter::toProtoMotionEvent(event, *message.get(), /*isRedacted=*/true);
    com::android::internal::AndroidMotionEvent proto =
            convertToLiteProto<com::android::internal::AndroidMotionEvent>(message);

    EXPECT_EQ(proto.event_id(), 1u);
    EXPECT_EQ(proto.event_time_nanos(), 2);
    EXPECT_EQ(proto.down_time_nanos(), 3);
    EXPECT_EQ(proto.source(), AINPUT_SOURCE_MOUSE);
    EXPECT_EQ(proto.action(), AMOTION_EVENT_ACTION_BUTTON_PRESS);
    EXPECT_EQ(proto.device_id(), 4);
    EXPECT_EQ(proto.display_id(), 5);
    EXPECT_EQ(proto.classification(), static_cast<int32_t>(AMOTION_EVENT_CLASSIFICATION_PINCH));
    EXPECT_EQ(proto.flags(), ftl::Flags<MotionFlag>(MotionFlag::CANCELED).get());
    EXPECT_EQ(proto.policy_flags(), 7u);
    EXPECT_EQ(proto.button_state(), 8u);
    EXPECT_EQ(proto.action_button(), 9);

    // Redacted fields
    EXPECT_FALSE(proto.has_meta_state());
    EXPECT_FALSE(proto.has_cursor_position_x());
    EXPECT_FALSE(proto.has_cursor_position_y());
    EXPECT_FALSE(proto.has_precision_x());
    EXPECT_FALSE(proto.has_precision_y());

    ASSERT_EQ(proto.pointer_size(), 2);

    const com::android::internal::AndroidMotionEvent_Pointer& pointer1 = proto.pointer(0);
    EXPECT_EQ(pointer1.pointer_id(), 15);
    EXPECT_EQ(pointer1.tool_type(), AMOTION_EVENT_TOOL_TYPE_MOUSE);
    ASSERT_EQ(pointer1.axis_value_size(), 3);
    EXPECT_THAT(pointer1.axis_value(0), IsRedactedAxisValue(AMOTION_EVENT_AXIS_X));
    EXPECT_THAT(pointer1.axis_value(1), IsRedactedAxisValue(AMOTION_EVENT_AXIS_Y));
    EXPECT_THAT(pointer1.axis_value(2), IsRedactedAxisValue(AMOTION_EVENT_AXIS_PRESSURE));

    const com::android::internal::AndroidMotionEvent_Pointer& pointer2 = proto.pointer(1);
    EXPECT_EQ(pointer2.pointer_id(), 16);
    EXPECT_EQ(pointer2.tool_type(), AMOTION_EVENT_TOOL_TYPE_FINGER);
    ASSERT_EQ(pointer2.axis_value_size(), 3);
    EXPECT_THAT(pointer2.axis_value(0), IsRedactedAxisValue(AMOTION_EVENT_AXIS_X));
    EXPECT_THAT(pointer2.axis_value(1), IsRedactedAxisValue(AMOTION_EVENT_AXIS_Y));
    EXPECT_THAT(pointer2.axis_value(2), IsRedactedAxisValue(AMOTION_EVENT_AXIS_PRESSURE));
}

// Test any special handling for zero values for pointer events.
TEST(AndroidInputEventProtoConverterTest, ToProtoMotionEvent_ZeroValues) {
    TracedMotionEvent event{};
    event.id = 0;
    event.eventTime = 0;
    event.downTime = 0;
    event.source = AINPUT_SOURCE_MOUSE;
    event.action = AMOTION_EVENT_ACTION_BUTTON_PRESS;
    event.deviceId = 0;
    event.displayId = ui::LogicalDisplayId(0);
    event.classification = {};
    event.flags = {};
    event.policyFlags = {};
    event.buttonState = 0;
    event.actionButton = 0;
    event.xCursorPosition = 0.0f;
    event.yCursorPosition = 0.0f;
    event.metaState = 0;
    event.xPrecision = 0.0f;
    event.yPrecision = 0.0f;
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 0,
            .toolType = ToolType::MOUSE,
    });
    event.pointerProperties.emplace_back(PointerProperties{
            .id = 1,
            .toolType = ToolType::FINGER,
    });
    // Zero values for x and y axes are always traced for pointer events.
    // However, zero values for other axes may not necessarily be traced.
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 0.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 1.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 0.0f);
    event.pointerCoords.emplace_back();
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 0.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 0.0f);
    event.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, 0.0f);

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidMotionEvent> message;
    TestProtoConverter::toProtoMotionEvent(event, *message.get(), /*isRedacted=*/false);
    com::android::internal::AndroidMotionEvent proto =
            convertToLiteProto<com::android::internal::AndroidMotionEvent>(message);

    EXPECT_EQ(proto.event_id(), 0u);
    EXPECT_EQ(proto.event_time_nanos(), 0);
    EXPECT_EQ(proto.down_time_nanos(), 0);
    EXPECT_EQ(proto.source(), AINPUT_SOURCE_MOUSE);
    EXPECT_EQ(proto.action(), AMOTION_EVENT_ACTION_BUTTON_PRESS);
    EXPECT_EQ(proto.device_id(), 0);
    EXPECT_EQ(proto.display_id(), 0);
    EXPECT_EQ(proto.classification(), 0);
    EXPECT_EQ(proto.flags(), 0u);
    EXPECT_EQ(proto.policy_flags(), 0u);
    EXPECT_EQ(proto.button_state(), 0u);
    EXPECT_EQ(proto.action_button(), 0);
    EXPECT_EQ(proto.cursor_position_x(), 0.0f);
    EXPECT_EQ(proto.cursor_position_y(), 0.0f);
    EXPECT_EQ(proto.meta_state(), 0u);
    EXPECT_EQ(proto.precision_x(), 0.0f);
    EXPECT_EQ(proto.precision_y(), 0.0f);

    ASSERT_EQ(proto.pointer_size(), 2);

    const com::android::internal::AndroidMotionEvent_Pointer& pointer1 = proto.pointer(0);
    EXPECT_EQ(pointer1.pointer_id(), 0);
    EXPECT_EQ(pointer1.tool_type(), AMOTION_EVENT_TOOL_TYPE_MOUSE);
    ASSERT_EQ(pointer1.axis_value_size(), 2);
    EXPECT_THAT(pointer1.axis_value(0), IsAxisValue(AMOTION_EVENT_AXIS_X, 0.0f));
    EXPECT_THAT(pointer1.axis_value(1), IsAxisValue(AMOTION_EVENT_AXIS_Y, 1.0f));

    const com::android::internal::AndroidMotionEvent_Pointer& pointer2 = proto.pointer(1);
    EXPECT_EQ(pointer2.pointer_id(), 1);
    EXPECT_EQ(pointer2.tool_type(), AMOTION_EVENT_TOOL_TYPE_FINGER);
    ASSERT_EQ(pointer2.axis_value_size(), 2);
    EXPECT_THAT(pointer2.axis_value(0), IsAxisValue(AMOTION_EVENT_AXIS_X, 0.0f));
    EXPECT_THAT(pointer2.axis_value(1), IsAxisValue(AMOTION_EVENT_AXIS_Y, 0.0f));
}

TEST(AndroidInputEventProtoConverterTest, ToProtoKeyEvent) {
    TracedKeyEvent event{};
    event.id = 1;
    event.eventTime = 2;
    event.downTime = 3;
    event.source = AINPUT_SOURCE_KEYBOARD;
    event.action = AKEY_EVENT_ACTION_DOWN;
    event.deviceId = 4;
    event.displayId = ui::LogicalDisplayId(5);
    event.repeatCount = 6;
    event.flags = 7;
    event.policyFlags = ftl::Flags<PolicyFlag>(8);
    event.keyCode = 9;
    event.scanCode = 10;
    event.metaState = 11;

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidKeyEvent> message;
    TestProtoConverter::toProtoKeyEvent(event, *message.get(), /*isRedacted=*/false);
    com::android::internal::AndroidKeyEvent proto =
            convertToLiteProto<com::android::internal::AndroidKeyEvent>(message);

    EXPECT_EQ(proto.event_id(), 1u);
    EXPECT_EQ(proto.event_time_nanos(), 2);
    EXPECT_EQ(proto.down_time_nanos(), 3);
    EXPECT_EQ(proto.source(), AINPUT_SOURCE_KEYBOARD);
    EXPECT_EQ(proto.action(), AKEY_EVENT_ACTION_DOWN);
    EXPECT_EQ(proto.device_id(), 4);
    EXPECT_EQ(proto.display_id(), 5);
    EXPECT_EQ(proto.repeat_count(), 6);
    EXPECT_EQ(proto.flags(), 7u);
    EXPECT_EQ(proto.policy_flags(), 8u);
    EXPECT_EQ(proto.key_code(), 9);
    EXPECT_EQ(proto.scan_code(), 10u);
    EXPECT_EQ(proto.meta_state(), 11u);
}

TEST(AndroidInputEventProtoConverterTest, ToProtoKeyEvent_Redacted) {
    TracedKeyEvent event{};
    event.id = 1;
    event.eventTime = 2;
    event.downTime = 3;
    event.source = AINPUT_SOURCE_KEYBOARD;
    event.action = AKEY_EVENT_ACTION_DOWN;
    event.deviceId = 4;
    event.displayId = ui::LogicalDisplayId(5);
    event.repeatCount = 6;
    event.flags = 7;
    event.policyFlags = ftl::Flags<PolicyFlag>(8);
    event.keyCode = 9;
    event.scanCode = 10;
    event.metaState = 11;

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidKeyEvent> message;
    TestProtoConverter::toProtoKeyEvent(event, *message.get(), /*isRedacted=*/true);
    com::android::internal::AndroidKeyEvent proto =
            convertToLiteProto<com::android::internal::AndroidKeyEvent>(message);

    EXPECT_EQ(proto.event_id(), 1u);
    EXPECT_EQ(proto.event_time_nanos(), 2);
    EXPECT_EQ(proto.down_time_nanos(), 3);
    EXPECT_EQ(proto.source(), AINPUT_SOURCE_KEYBOARD);
    EXPECT_EQ(proto.action(), AKEY_EVENT_ACTION_DOWN);
    EXPECT_EQ(proto.device_id(), 4);
    EXPECT_EQ(proto.display_id(), 5);
    EXPECT_EQ(proto.repeat_count(), 6);
    EXPECT_EQ(proto.flags(), 7u);
    EXPECT_EQ(proto.policy_flags(), 8u);

    // Redacted fields
    EXPECT_FALSE(proto.has_key_code());
    EXPECT_FALSE(proto.has_scan_code());
    EXPECT_FALSE(proto.has_meta_state());
}

TEST(AndroidInputEventProtoConverterTest, ToProtoWindowDispatchEvent_Motion_IdentityTransform) {
    TracedMotionEvent motion{};
    motion.pointerProperties.emplace_back(PointerProperties{
            .id = 4,
            .toolType = ToolType::MOUSE,
    });
    motion.pointerCoords.emplace_back();
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 5.0f);
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 6.0f);

    WindowDispatchArgs args{};
    args.eventEntry = motion;
    args.vsyncId = 1;
    args.windowId = 2;
    ftl::Flags<MotionFlag> resolvedFlags = MotionFlag::WINDOW_IS_OBSCURED;
    args.resolvedMotionFlags = resolvedFlags;
    args.rawTransform = ui::Transform{};
    args.transform = ui::Transform{};

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidWindowInputDispatchEvent>
            message;
    TestProtoConverter::toProtoWindowDispatchEvent(args, *message.get(), /*isRedacted=*/false);
    com::android::internal::AndroidWindowInputDispatchEvent proto =
            convertToLiteProto<com::android::internal::AndroidWindowInputDispatchEvent>(message);

    EXPECT_EQ(proto.event_id(), 0u);
    EXPECT_EQ(proto.vsync_id(), 1);
    EXPECT_EQ(proto.window_id(), 2);
    EXPECT_EQ(proto.resolved_flags(), resolvedFlags.get());

    ASSERT_EQ(proto.dispatched_pointer_size(), 1);
    const com::android::internal::AndroidWindowInputDispatchEvent_DispatchedPointer& pointer =
            proto.dispatched_pointer(0);
    EXPECT_EQ(pointer.pointer_id(), 4);
    // Since we are using identity transforms, the axis values will be identical to those in the
    // traced event, so they should not be traced here.
    EXPECT_FALSE(pointer.has_x_in_display());
    EXPECT_FALSE(pointer.has_y_in_display());
    EXPECT_EQ(pointer.axis_value_in_window_size(), 0);
}

TEST(AndroidInputEventProtoConverterTest, ToProtoWindowDispatchEvent_Motion_CustomTransform) {
    TracedMotionEvent motion{};
    motion.pointerProperties.emplace_back(PointerProperties{
            .id = 4,
            .toolType = ToolType::MOUSE,
    });
    motion.pointerCoords.emplace_back();
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 8.0f);
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 6.0f);

    WindowDispatchArgs args{};
    args.eventEntry = motion;
    args.vsyncId = 1;
    args.windowId = 2;
    ftl::Flags<MotionFlag> resolvedFlags = MotionFlag::WINDOW_IS_OBSCURED;
    args.resolvedMotionFlags = resolvedFlags;
    args.rawTransform.set(2, 0, 0, 0.5);
    args.transform.set(1.0, 0, 0, 0.5);

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidWindowInputDispatchEvent>
            message;
    TestProtoConverter::toProtoWindowDispatchEvent(args, *message.get(), /*isRedacted=*/false);
    com::android::internal::AndroidWindowInputDispatchEvent proto =
            convertToLiteProto<com::android::internal::AndroidWindowInputDispatchEvent>(message);

    EXPECT_EQ(proto.event_id(), 0u);
    EXPECT_EQ(proto.vsync_id(), 1);
    EXPECT_EQ(proto.window_id(), 2);
    EXPECT_EQ(proto.resolved_flags(), resolvedFlags.get());

    ASSERT_EQ(proto.dispatched_pointer_size(), 1);
    const com::android::internal::AndroidWindowInputDispatchEvent_DispatchedPointer& pointer =
            proto.dispatched_pointer(0);
    EXPECT_EQ(pointer.pointer_id(), 4);
    // Only the transformed axis-values that differ from the traced event will be traced.
    EXPECT_EQ(pointer.x_in_display(), 16.0f); // MotionEvent::getRawX
    EXPECT_EQ(pointer.y_in_display(), 3.0f);  // MotionEvent::getRawY
    ASSERT_EQ(pointer.axis_value_in_window_size(), 1);
    EXPECT_THAT(pointer.axis_value_in_window(0), IsAxisValue(AMOTION_EVENT_AXIS_Y, 3.0f));
}

TEST(AndroidInputEventProtoConverterTest, ToProtoWindowDispatchEvent_Motion_Redacted) {
    TracedMotionEvent motion{};
    motion.pointerProperties.emplace_back(PointerProperties{
            .id = 4,
            .toolType = ToolType::MOUSE,
    });
    motion.pointerCoords.emplace_back();
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_X, 5.0f);
    motion.pointerCoords.back().setAxisValue(AMOTION_EVENT_AXIS_Y, 6.0f);

    WindowDispatchArgs args{};
    args.eventEntry = motion;
    args.vsyncId = 1;
    args.windowId = 2;
    ftl::Flags<MotionFlag> resolvedFlags = MotionFlag::WINDOW_IS_OBSCURED;
    args.resolvedMotionFlags = resolvedFlags;
    args.rawTransform = ui::Transform{};
    args.transform = ui::Transform{};

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidWindowInputDispatchEvent>
            message;
    TestProtoConverter::toProtoWindowDispatchEvent(args, *message.get(), /*isRedacted=*/true);
    com::android::internal::AndroidWindowInputDispatchEvent proto =
            convertToLiteProto<com::android::internal::AndroidWindowInputDispatchEvent>(message);

    EXPECT_EQ(proto.event_id(), 0u);
    EXPECT_EQ(proto.vsync_id(), 1);
    EXPECT_EQ(proto.window_id(), 2);
    EXPECT_EQ(proto.resolved_flags(), resolvedFlags.get());
    // Redacted fields
    EXPECT_EQ(proto.dispatched_pointer_size(), 0);
}

TEST(AndroidInputEventProtoConverterTest, ToProtoWindowDispatchEvent_Key) {
    TracedKeyEvent key{};

    WindowDispatchArgs args{};
    args.eventEntry = key;
    args.vsyncId = 1;
    args.windowId = 2;
    args.resolvedMotionFlags = MotionFlag::WINDOW_IS_OBSCURED;
    args.rawTransform = ui::Transform{};
    args.transform = ui::Transform{};

    protozero::HeapBuffered<com::android::internal::pbzero::AndroidWindowInputDispatchEvent>
            message;
    TestProtoConverter::toProtoWindowDispatchEvent(args, *message.get(), /*isRedacted=*/true);
    com::android::internal::AndroidWindowInputDispatchEvent proto =
            convertToLiteProto<com::android::internal::AndroidWindowInputDispatchEvent>(message);

    EXPECT_EQ(proto.event_id(), 0u);
    EXPECT_EQ(proto.vsync_id(), 1);
    EXPECT_EQ(proto.window_id(), 2);
    EXPECT_EQ(proto.resolved_flags(), ftl::Flags<MotionFlag>(MotionFlag::WINDOW_IS_OBSCURED).get());
}

void checkBitmask(const std::string& bitmask, const std::vector<uint32_t>& expected) {
    ASSERT_EQ(bitmask.size(), expected.size() * sizeof(uint32_t));
    const char* expectedData = reinterpret_cast<const char*>(expected.data());
    for (size_t i = 0; i < bitmask.size(); i++) {
        ASSERT_EQ(bitmask[i], expectedData[i]) << " at index " << i;
    }
}

TEST(AndroidInputEventProtoConverterTest, ToProtoEvdevDeviceAdditionEvent) {
    input_trace::TracedEvdevDevice device{};
    device.eventHubId = 1;
    device.evdevNodeNumber = 2;
    device.identifier.name = "test name";
    device.identifier.location = "test location";
    device.identifier.uniqueId = "test unique id";
    device.identifier.bus = 3;
    device.identifier.vendor = 4;
    device.identifier.product = 5;
    device.identifier.version = 6;
    device.evBitmask = {(1 << EV_SYN) | (1 << EV_KEY) | (1 << EV_ABS)};
    device.propBitmask = {1 << INPUT_PROP_POINTING_STICK};
    device.eventTypeBitmasks[EV_KEY] = {0, 1 << (KEY_X - 32)};
    device.absInfos[ABS_MT_POSITION_X] = {
            .minValue = 10,
            .maxValue = 11,
            .flat = 12,
            .fuzz = 13,
            .resolution = 14,
    };
    device.axisStates[EV_KEY][KEY_X] = 1;
    device.axisStates[EV_KEY][KEY_Y] = 0;
    device.absMtStates[ABS_MT_POSITION_X] = {15, 0, 0, 0};

    protozero::HeapBuffered<com::android::internal::pbzero::EvdevEvent> message;
    TestProtoConverter::toProtoEvdevDeviceAdditionEvent(device, *message.get());
    com::android::internal::EvdevEvent proto =
            convertToLiteProto<com::android::internal::EvdevEvent>(message);

    EXPECT_EQ(proto.device_id(), 1u);
    ASSERT_TRUE(proto.has_add_event());
    const auto& addEvent = proto.add_event();
    ASSERT_TRUE(addEvent.has_device());
    const com::android::internal::EvdevDevice& evdevDevice = addEvent.device();

    EXPECT_EQ(evdevDevice.device_id(), 1u);
    EXPECT_EQ(evdevDevice.device_num(), 2u);
    EXPECT_EQ(evdevDevice.name(), "test name");
    EXPECT_EQ(evdevDevice.phys(), "test location");
    EXPECT_EQ(evdevDevice.uniq(), "test unique id");
    ASSERT_TRUE(evdevDevice.has_id());
    const com::android::internal::EvdevDevice_Identifier& id = evdevDevice.id();
    EXPECT_EQ(id.bustype(), 3u);
    EXPECT_EQ(id.vendor(), 4u);
    EXPECT_EQ(id.product(), 5u);
    EXPECT_EQ(id.version(), 6u);

    ASSERT_TRUE(evdevDevice.has_ev_bitmask());
    checkBitmask(evdevDevice.ev_bitmask(), device.evBitmask);

    ASSERT_TRUE(evdevDevice.has_prop_bitmask());
    checkBitmask(evdevDevice.prop_bitmask(), device.propBitmask);

    ASSERT_EQ(evdevDevice.event_type_bitmasks().size(), 1u);
    google::protobuf::Map<uint32_t, std::string>::const_iterator keyBitmaskIt =
            evdevDevice.event_type_bitmasks().find(EV_KEY);
    ASSERT_NE(keyBitmaskIt, evdevDevice.event_type_bitmasks().end());
    checkBitmask(keyBitmaskIt->second, device.eventTypeBitmasks.at(EV_KEY));

    ASSERT_EQ(evdevDevice.absolute_axis_infos().size(), 1u);
    google::protobuf::Map<uint32_t, com::android::internal::EvdevDevice_AbsInfo>::const_iterator
            absInfoIt = evdevDevice.absolute_axis_infos().find(ABS_MT_POSITION_X);
    ASSERT_NE(absInfoIt, evdevDevice.absolute_axis_infos().end());
    const com::android::internal::EvdevDevice_AbsInfo& absInfo = absInfoIt->second;
    EXPECT_EQ(absInfo.minimum(), 10);
    EXPECT_EQ(absInfo.maximum(), 11);
    EXPECT_EQ(absInfo.flat(), 12);
    EXPECT_EQ(absInfo.fuzz(), 13);
    EXPECT_EQ(absInfo.resolution(), 14);

    ASSERT_EQ(evdevDevice.axis_states().size(), 1u);
    google::protobuf::Map<uint32_t, com::android::internal::EvdevDevice_AxisMap>::const_iterator
            axisMapIt = evdevDevice.axis_states().find(EV_KEY);
    ASSERT_NE(axisMapIt, evdevDevice.axis_states().end());
    ASSERT_THAT(axisMapIt->second.axis_states(), ElementsAre(Pair(KEY_X, 1)));

    ASSERT_EQ(evdevDevice.abs_mt_states().size(), 1u);
    google::protobuf::Map<uint32_t,
                          com::android::internal::EvdevDevice_SlotValuesMap>::const_iterator
            slotValuesMapIt = evdevDevice.abs_mt_states().find(ABS_MT_POSITION_X);
    ASSERT_NE(slotValuesMapIt, evdevDevice.abs_mt_states().end());
    ASSERT_THAT(slotValuesMapIt->second.slot_values(), ElementsAre(Pair(0u, 15)));
}

TEST(AndroidInputEventProtoConverterTest, ToProtoEvdevDevicesSnapshotEvent) {
    // ToProtoEvdevDeviceAdditionEvent already tests the TracedEvdevDevice to proto conversion, so
    // here we just need minimal TracedEvdevDevice structs.
    const std::vector<input_trace::TracedEvdevDevice> devices = {
            input_trace::TracedEvdevDevice{
                    .eventHubId = 1,
                    .evdevNodeNumber = 2,
                    .identifier = InputDeviceIdentifier(),
            },
            input_trace::TracedEvdevDevice{
                    .eventHubId = 2,
                    .evdevNodeNumber = 3,
                    .identifier = InputDeviceIdentifier(),
            },
    };

    protozero::HeapBuffered<com::android::internal::pbzero::EvdevEvent> message;
    TestProtoConverter::toProtoEvdevDevicesSnapshotEvent(devices, *message.get());
    com::android::internal::EvdevEvent proto =
            convertToLiteProto<com::android::internal::EvdevEvent>(message);

    EXPECT_FALSE(proto.has_device_id());
    ASSERT_TRUE(proto.has_snapshot());
    const auto& snapshot = proto.snapshot();

    ASSERT_EQ(snapshot.devices().size(), 2);
    ASSERT_EQ(snapshot.devices()[0].device_id(), 1u);
    ASSERT_EQ(snapshot.devices()[1].device_id(), 2u);
}

} // namespace

} // namespace android::inputdispatcher::trace
