/*
 * Copyright 2026 The Android Open Source Project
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

#include <ftl/small_set.h>
#include <gtest/gtest.h>

#include <iterator>
#include <string>
#include <string_view>

using namespace std::string_literals;
using namespace std::string_view_literals;

namespace android::test {

using ftl::SmallSet;

// Keep in sync with example usage in header file.
TEST(SmallSet, Example) {
  ftl::SmallSet<int, 3> set;
  EXPECT_TRUE(set.empty());
  EXPECT_FALSE(set.dynamic());

  set = {123, -1, 42};
  EXPECT_EQ(set.size(), 3u);
  EXPECT_FALSE(set.dynamic());

  EXPECT_TRUE(set.contains(123));
  EXPECT_NE(set.find(42), set.end());

  set.insert(0);
  EXPECT_TRUE(set.dynamic());

  EXPECT_EQ(set, (SmallSet{-1, 0, 42, 123}));
}

TEST(SmallSet, Construct) {
  {
    // Default constructor.
    SmallSet<int, 2> set;

    EXPECT_TRUE(set.empty());
    EXPECT_FALSE(set.dynamic());
  }
  {
    // Array constructor.
    const int ints[] = {1, 2, 3};
    SmallSet set(ints);

    static_assert(std::is_same_v<decltype(set), SmallSet<int, 3>>);
    EXPECT_EQ(set, (SmallSet{1, 2, 3}));
    EXPECT_FALSE(set.dynamic());
  }
  {
    // Iterator constructor.
    const int ints[] = {1, 2, 3};
    SmallSet<int, 3> set(std::begin(ints), std::end(ints));

    EXPECT_EQ(set, (SmallSet{1, 2, 3}));
    EXPECT_FALSE(set.dynamic());
  }
  {
    // Variadic constructor with same types.
    SmallSet set = {1, 2, 3};

    static_assert(std::is_same_v<decltype(set), SmallSet<int, 3>>);
    EXPECT_EQ(set, (SmallSet{1, 2, 3}));
    EXPECT_FALSE(set.dynamic());
  }
  {
    // Variadic constructor with different types.
    const auto copy = "xyz"s;
    SmallSet set = {copy, "abc", "???"s};

    static_assert(std::is_same_v<decltype(set), SmallSet<std::string, 3>>);
    EXPECT_EQ(set, (SmallSet{"xyz"s, "abc"s, "???"s}));
    EXPECT_FALSE(set.dynamic());
  }
  {
    // In-place constructor forwarding constructor args.
    SmallSet<std::string, 5> set =
        ftl::init::list<std::string>("abc")("xyz"s)(3u, '?');

    EXPECT_EQ(set.size(), 3u);
    EXPECT_EQ(set.max_size(), 5u);
    EXPECT_FALSE(set.dynamic());

    EXPECT_EQ(set, (SmallSet{"abc"s, "xyz"s, "???"s}));
  }
  {
    // In-place constructor with implicit size.
    SmallSet set = ftl::init::list<std::string>("abc")("123456", 3u)(3u, '?');

    static_assert(std::is_same_v<decltype(set), SmallSet<std::string, 3>>);
    EXPECT_EQ(set.size(), 3u);
    EXPECT_EQ(set.max_size(), 3u);
    EXPECT_FALSE(set.dynamic());

    EXPECT_EQ(set, (SmallSet{"abc"s, "123"s, "???"s}));
  }
}

TEST(SmallSet, Assign) {
  {
    // Same types; smaller capacity.
    SmallSet set1 = {'k', 'M', 'G'};
    const SmallSet set2 = {'T', 'P'};

    set1 = set2;
    EXPECT_EQ(set1, set2);
  }
  {
    // Convertible types; same capacity.
    SmallSet set1 = {"mega"s, "giga"s};
    const SmallSet set2 = {"tera"s, "peta"s};

    set1 = set2;
    EXPECT_EQ(set1, set2);
  }
  {
    // Convertible types; zero capacity.
    SmallSet<std::string, 0> set1 = SmallSet{"mega"s, "giga"s};
    const SmallSet<std::string, 0> set2 = SmallSet{"tera"s, "peta"s};

    set1 = set2;
    EXPECT_EQ(set1, set2);
  }
}

TEST(SmallSet, UniqueElements) {
  {
    // Duplicate elements are discarded.
    const SmallSet set = {1, 2, 3, 2, 3, 1, 3, 2, 1};

    EXPECT_EQ(set.size(), 3u);
    EXPECT_EQ(set.max_size(), 9u);

    EXPECT_EQ(set, (SmallSet{1, 2, 3}));
  }
  {
    // Duplicate elements may be reordered.
    const SmallSet set = {'a', 'b', 'b', 'b', 'c', 'a', 'd', 'c', 'e', 'd', 'a', 'f'};

    EXPECT_EQ(set.size(), 6u);
    EXPECT_EQ(set.max_size(), 12u);

    EXPECT_EQ(set, (SmallSet{'a', 'b', 'c', 'd', 'e', 'f'}));
  }
}

TEST(SmallSet, ContainsAndFind) {
  {
    const SmallSet set = {'a', 'b', 'c'};

    EXPECT_TRUE(set.contains('a'));
    EXPECT_TRUE(set.contains('b'));
    EXPECT_TRUE(set.contains('c'));
    EXPECT_FALSE(set.contains('d'));

    const auto it = set.find('b');
    ASSERT_NE(it, set.end());
    EXPECT_EQ(*it, 'b');

    EXPECT_EQ(set.find('z'), set.end());
  }
  {
    // Heterogeneous lookup with string_view on std::string set.
    const SmallSet set = {"abc"s, "xyz"s, "???"s};

    EXPECT_TRUE(set.contains("abc"sv));
    EXPECT_TRUE(set.contains("xyz"sv));
    EXPECT_TRUE(set.contains("???"sv));
    EXPECT_FALSE(set.contains("notFound"sv));

    const auto it = set.find("xyz"sv);
    ASSERT_NE(it, set.end());
    EXPECT_EQ(*it, "xyz"s);

    EXPECT_EQ(set.find("notFound"sv), set.end());
  }
}

TEST(SmallSet, Iterators) {
  SmallSet set = {1, 2, 3};

  // Verifying const_iterator semantics.
  static_assert(std::is_same_v<decltype(*set.begin()), const int&>);
  static_assert(std::is_same_v<decltype(*set.cbegin()), const int&>);

  int sum = 0;
  for (const auto& elem : set) {
    sum += elem;
  }
  EXPECT_EQ(sum, 6);
}

template <typename Capacity>
struct SmallSetTest : testing::Test {
  static constexpr std::size_t kCapacity = Capacity{}();
};

template <std::size_t N>
using Capacity = std::integral_constant<std::size_t, N>;

using Capacities = testing::Types<Capacity<3>, Capacity<0>>;
TYPED_TEST_SUITE(SmallSetTest, Capacities, );

TYPED_TEST(SmallSetTest, Insert) {
  SmallSet<std::string, TestFixture::kCapacity> set;

  {
    const auto [it, ok] = set.insert("abc");
    ASSERT_TRUE(ok);
    EXPECT_EQ(*it, "abc"s);
  }
  {
    std::string s = "xyz";
    const auto [it, ok] = set.insert(std::move(s));
    ASSERT_TRUE(ok);
    EXPECT_EQ(*it, "xyz"s);
  }
  {
    const auto [it, ok] = set.insert("???");
    ASSERT_TRUE(ok);
    EXPECT_EQ(*it, "???"s);
    if constexpr (set.static_capacity() > 0) {
      EXPECT_FALSE(set.dynamic());
    } else {
      EXPECT_TRUE(set.dynamic());
    }
  }
  {
    // Insertion fails if element exists.
    const auto [it, ok] = set.insert("abc");
    EXPECT_FALSE(ok);
    EXPECT_EQ(*it, "abc"s);
    if constexpr (set.static_capacity() > 0) {
      EXPECT_FALSE(set.dynamic());
    } else {
      EXPECT_TRUE(set.dynamic());
    }
  }
  {
    // Insertion at capacity promotes the set.
    const auto [it, ok] = set.insert("dynamic");
    ASSERT_TRUE(ok);
    EXPECT_EQ(*it, "dynamic"s);
    EXPECT_TRUE(set.dynamic());
  }
  {
    // Insert with iterators
    ftl::SmallVector<int, 3> values{1, 2, 3};
    SmallSet<int, 3> set;
    set.insert(values.begin(), values.end());
    EXPECT_EQ(set, (SmallSet{1, 2, 3}));
  }

  EXPECT_EQ(set, (SmallSet{"abc"s, "xyz"s, "???"s, "dynamic"s}));
}

TEST(SmallSet, Erase) {
  {
    SmallSet set = {1, 2, 3, 4};
    EXPECT_FALSE(set.dynamic());

    EXPECT_FALSE(set.erase(0));  // Key not found.

    EXPECT_TRUE(set.erase(2));
    EXPECT_EQ(set, (SmallSet{1, 3, 4}));

    EXPECT_TRUE(set.erase(1));
    EXPECT_EQ(set, (SmallSet{3, 4}));

    EXPECT_TRUE(set.erase(4));
    EXPECT_EQ(set, (SmallSet{3}));

    EXPECT_TRUE(set.erase(3));
    EXPECT_FALSE(set.erase(3));  // Key not found.

    EXPECT_TRUE(set.empty());
    EXPECT_FALSE(set.dynamic());
  }
  {
    SmallSet set = {1, 2, 3};
    set.insert(4);
    EXPECT_TRUE(set.dynamic());

    EXPECT_FALSE(set.erase(0));  // Key not found.

    EXPECT_TRUE(set.erase(2));
    EXPECT_EQ(set, (SmallSet{1, 3, 4}));

    const auto it = set.find(1);
    ASSERT_NE(it, set.end());
    set.erase(it);
    EXPECT_EQ(set, (SmallSet{3, 4}));

    EXPECT_TRUE(set.erase(4));
    EXPECT_EQ(set, (SmallSet{3}));

    EXPECT_TRUE(set.erase(3));
    EXPECT_FALSE(set.erase(3));  // Key not found.

    EXPECT_TRUE(set.empty());
    EXPECT_TRUE(set.dynamic());
  }
}

TEST(SmallSet, Clear) {
  SmallSet set = {1, 2, 3};

  set.clear();

  EXPECT_TRUE(set.empty());
  EXPECT_FALSE(set.dynamic());

  set = {1, 2, 3};
  set.insert(4);

  set.clear();

  EXPECT_TRUE(set.empty());
  EXPECT_TRUE(set.dynamic());
}

TEST(SmallSet, KeyEqual) {
  struct KeyEqual {
    bool operator()(int lhs, int rhs) const { return lhs % 10 == rhs % 10; }
  };

  SmallSet<int, 1, KeyEqual> set;

  EXPECT_TRUE(set.insert(3).second);
  EXPECT_FALSE(set.insert(13).second);

  EXPECT_TRUE(set.insert(22).second);
  EXPECT_TRUE(set.contains(42));

  EXPECT_TRUE(set.insert(111).second);
  EXPECT_TRUE(set.contains(321));

  set.erase(123);
  using ExpectedSet = SmallSet<int, 2, KeyEqual>;
  EXPECT_EQ(set, (ExpectedSet{1, 2}));
}

TEST(SmallSet, IsSmallSet) {
  static_assert(!ftl::is_small_set<int>::value);
  static_assert(!ftl::is_small_set<std::string>::value);

  static_assert(ftl::is_small_set<SmallSet<int, 3>>::value);
  static_assert(ftl::is_small_set<SmallSet<std::string, 0>>::value);

  struct CustomEqual {
    bool operator()(int a, int b) const { return a == b; }
  };
  static_assert(ftl::is_small_set<SmallSet<int, 2, CustomEqual>>::value);
}

}  // namespace android::test

