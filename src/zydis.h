/* Zydis.h for zig's translate-c: Zycore's static asserts (C11 _Static_assert) translate wrongly (a sum of bools
   as u1), so they are dropped here; the C compile of Zydis itself keeps them. */
#include <Zycore/Defines.h>
#undef ZYAN_STATIC_ASSERT
#define ZYAN_STATIC_ASSERT(x)
#include <Zydis/Zydis.h>
