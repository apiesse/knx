#pragma once

#include <stdint.h>

// Consecutive restarts caused by Platform::fatalError(), kept in memory that a restart
// does not clear. Trivial on purpose: a constructor would erase the count at boot.
struct FatalRestarts
{
    uint32_t value;
    uint32_t check;

    static constexpr uint32_t Magic = 0x4B4E5846;
    static constexpr uint32_t Immediate = 3;
    static constexpr uint32_t FirstWaitSeconds = 30;
    static constexpr uint32_t MaxWaitSeconds = 900;

    // After a power cycle the memory holds noise, which reads as zero restarts.
    uint32_t count() const { return (value ^ Magic) == check ? value : 0; }
    void set(uint32_t count)
    {
        value = count;
        check = count ^ Magic;
    }
    uint32_t add()
    {
        const uint32_t previous = count();
        set(previous == UINT32_MAX ? previous : previous + 1);
        return value;
    }

    // An error that every start meets again must not become a tight restart loop.
    static uint32_t waitSeconds(uint32_t count)
    {
        if (count <= Immediate)
            return 0;
        const uint32_t doublings = count - Immediate - 1;
        const uint32_t wait = doublings < 5 ? FirstWaitSeconds << doublings : MaxWaitSeconds;
        return wait < MaxWaitSeconds ? wait : MaxWaitSeconds;
    }
};
