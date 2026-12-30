#include "knx/bau_systemB_device.h"
#include "knx/cemi_frame.h"
#include "knx/dpt.h"
#include "fatal_restart.h"
#include <cassert>
#include <cstring>
#include <vector>
#include <cstdlib>
#include <limits>
#include <algorithm>
#include <type_traits>

static uint32_t now = 1;
static bool heapExhausted = false;
extern "C" void *memory_test_malloc(size_t size) { return heapExhausted ? nullptr : malloc(size); }
uint32_t millis() { return now; }
void delay(uint32_t ms) { now += ms; }
void delayMicroseconds(unsigned int) {}
void pinMode(uint32_t, uint32_t) {}
void digitalWrite(uint32_t, uint32_t) {}
uint32_t digitalRead(uint32_t) { return 0; }
void attachInterrupt(uint32_t, voidFuncPtr, uint32_t) {}

class FakePlatform : public Platform {
public:
    alignas(4) uint8_t storage[4096] = {};
    void restart() override {}
    void fatalError() override { std::abort(); }
    uint8_t* getNonVolatileMemoryStart() override { return storage; }
    size_t getNonVolatileMemorySize() override { return sizeof(storage); }
};

// InterfaceObject borrows property objects; the fixture releases the dynamically
// constructed defaults after exercising the actual stack, before array teardown.
static void releaseProperties(InterfaceObject &object) {
    std::vector<Property*> properties;
    for (unsigned id = 0; id < 256; ++id) {
        Property *p = object.property(static_cast<PropertyID>(id));
        if (p) properties.push_back(p);
    }
    for (auto *p : properties) delete p;
}

class Link : public DataLinkLayer {
public:
    std::vector<CemiFrame> sent;
    bool reject = false;
    Link(DeviceObject &d, NetworkLayerEntity &n, Platform &p, BusAccessUnit &b) : DataLinkLayer(d,n,p,b) {}
    void loop() override {}
    void enabled(bool) override {}
    bool enabled() const override { return true; }
    DptMedium mediumType() const override { return KNX_TP1; }
    bool sendFrame(CemiFrame &frame) override {
        sent.push_back(frame);
        if (reject) dataConReceived(frame, false);
        return !reject;
    }
    void confirm(size_t index, bool success) { dataConReceived(sent.at(index), success); }
};

class Device : public BauSystemBDevice {
public:
    Link link;
    Device(Platform &p) : BauSystemBDevice(p), link(_deviceObj, _netLayer.getInterface(), p, *this) {
        _netLayer.getInterface().dataLinkLayer(link);
        _memory.readMemory();
    }
    ~Device() {
        releaseProperties(_deviceObj); releaseProperties(_appProgram);
        releaseProperties(_addrTable); releaseProperties(_assocTable); releaseProperties(_groupObjTable);
    }
    bool configured() override { return true; }
    bool enabled() override { return true; }
    void enabled(bool) override {}
    using BauSystemBDevice::sendNextGroupTelegram;
    using BauSystemBDevice::groupValueReadIndication;
    using BauSystemBDevice::groupValueReadAppLayerConfirm;
    using BauSystemB::propertyValueReadIndication;
    using BauSystemB::propertyValueExtReadIndication;
    ApplicationLayer &app() { return _appLayer; }
    InterfaceObject *getInterfaceObject(uint8_t index) override {
        return index == 2 ? static_cast<InterfaceObject*>(&_assocTable) : &_addrTable;
    }
    InterfaceObject *getInterfaceObject(ObjectType, uint16_t) override { return &_addrTable; }
    TableObject &table() { return _addrTable; }
    void load(TableObject &table, std::initializer_list<uint16_t> words) {
        const size_t size = words.size() * 2;
        uint8_t *memory = _memory.allocMemory(size);
        assert(memory);
        uint8_t *cursor = memory;
        for (uint16_t word : words) cursor = pushWord(word, cursor);
        std::vector<uint8_t> saved(table.saveSize());
        table.save(saved.data());
        saved[0] = LS_LOADED;
        pushInt(size, saved.data() + 1);
        pushInt(_memory.toRelative(memory), saved.data() + 5);
        table.restore(saved.data());
    }
    void loadGroups(uint16_t first = 0xdc08, uint16_t second = 0xdc08) {
        load(_addrTable, {2, 0x1101, 0x1102});
        load(_assocTable, {2, 1, 1, 2, 2});
        load(_groupObjTable, {2, first, second}); // defaults: 2-byte GO, C/W/R/T/U
    }
    void busWrite(uint16_t tsap, float value) {
        CemiFrame frame(3);
        frame.apdu().type(GroupValueWrite);
        GroupObject &go = _groupObjTable.get(tsap);
        uint8_t encoded[2];
        KNX_Encode_Value(KNXValue(value), encoded, 2, DPT_Value_Temp);
        std::memcpy(frame.apdu().data() + 1, encoded, 2);
        _appLayer.dataGroupIndication(NetworkLayerParameter, LowPriority, tsap, frame.apdu());
    }
};

class QuarantinedDevice : public Device {
public:
    explicit QuarantinedDevice(Platform &platform) : Device(platform) {}
    void admitGroups(bool enabled) { admitted = enabled; }
protected:
    bool groupCommunicationEnabled() const override { return admitted; }
private:
    bool admitted = false;
};

static void groupValueQuarantineTest() {
    FakePlatform platform;
    QuarantinedDevice device(platform);
    device.loadGroups();
    auto &go = device.groupObjectTable().get(1);
    unsigned received = 0;
    device.receivedGroupObjectCallback([](GroupObject&, void *context) {
        ++*static_cast<unsigned*>(context);
    }, &received);

    // Individual-address management still reaches the BAU while group traffic
    // is quarantined. This is the ETS P2P programming path.
    CemiFrame request(4);
    request.apdu().type(PropertyDescriptionRead);
    request.apdu().data()[1] = 2;
    request.apdu().data()[2] = PID_TABLE;
    request.apdu().data()[3] = 0;
    device.app().dataIndividualIndication(NetworkLayerParameter, LowPriority,
        0x11ff, request.apdu());
    assert(device.link.sent.size() == 1);
    assert(device.link.sent.back().apdu().type() == PropertyDescriptionResponse);
    device.link.sent.clear();

    device.busWrite(1, 23.0f);
    assert(!go.initialized() && received == 0);
    uint8_t response[2] = {0, 0};
    device.groupValueReadAppLayerConfirm(1, LowPriority, NetworkLayerParameter,
                                        SecurityControl{}, response, sizeof(response));
    assert(!go.initialized() && received == 0);
    assert(go.value(KNXValue(21.0f), DPT_Value_Temp));
    device.groupValueReadIndication(1, LowPriority, NetworkLayerParameter, SecurityControl{});
    device.sendNextGroupTelegram();
    assert(device.link.sent.empty());
    assert((float)go.value(DPT_Value_Temp) == 21.0f);

    device.admitGroups(true);
    device.busWrite(1, 25.0f);
    assert(received == 1 && (float)go.value(DPT_Value_Temp) == 25.0f);
    device.groupValueReadIndication(1, LowPriority, NetworkLayerParameter, SecurityControl{});
    assert(device.link.sent.size() == 1);
    assert(device.link.sent.back().apdu().type() == GroupValueResponse);
}

static void associationDescriptionTest() {
    FakePlatform platform;
    Device device(platform);
    // Replay the APDU on which ETS full download timed out: object 2, PID_TABLE.
    // The real association property advertises 65535 elements internally.
    CemiFrame request(4);
    request.apdu().type(PropertyDescriptionRead);
    request.apdu().data()[1] = 2;
    request.apdu().data()[2] = PID_TABLE;
    request.apdu().data()[3] = 0;
    device.app().dataIndividualIndication(NetworkLayerParameter, LowPriority,
        0x11ff, request.apdu());
    assert(device.link.sent.size() == 1);
    auto &response = device.link.sent.back().apdu();
    assert(response.type() == PropertyDescriptionResponse);
    assert(response.length() == 8);
    assert(response.data()[1] == 2 && response.data()[2] == PID_TABLE);
    assert(getWord(response.data() + 5) == 0x0fff);

    // Both response formats must answer large capacities without wrapping them
    // to zero, and must keep the four reserved count bits clear.
    for (uint16_t capacity : {0, 1, 4095, 4096, 65535}) {
        device.link.sent.clear();
        device.app().propertyDescriptionReadResponse(AckRequested, LowPriority,
            NetworkLayerParameter, 0x11ff, SecurityControl{}, 2, PID_TABLE,
            1, false, PDT_GENERIC_04, capacity, ReadLv3 | WriteLv0);
        device.app().propertyExtDescriptionReadResponse(AckRequested, LowPriority,
            NetworkLayerParameter, 0x11ff, SecurityControl{}, OT_ASSOC_TABLE,
            1, PID_TABLE, 1, 0, false, PDT_GENERIC_04, capacity, ReadLv3 | WriteLv0);
        assert(device.link.sent.size() == 2);
        const uint16_t expected = capacity > 0x0fff ? 0x0fff : capacity;
        assert(getWord(device.link.sent[0].apdu().data() + 5) == expected);
        assert(getWord(device.link.sent[1].apdu().data() + 13) == expected);
    }
}

static void memoryTest() {
    FakePlatform p;
    DeviceObject object;
    {
        Memory m(p, object);
        m.readMemory();
        auto *a = m.allocMemory(32), *b = m.allocMemory(32), *c = m.allocMemory(32), *d = m.allocMemory(32);
        assert(a && b && c && d);
        m.freeMemory(a); m.freeMemory(c); m.freeMemory(b);
        auto *abc = m.allocMemory(96);
        auto *tail = m.allocMemory(128);
        assert(abc == a && tail == d + 32);
        m.freeMemory(d); m.freeMemory(abc); m.freeMemory(tail);
        assert(m.allocMemory(4000) == a);
    }
    releaseProperties(object);
}

// The non-volatile area behind a RAM image, as on ESP-IDF.
class EepromPlatform : public Platform {
public:
    alignas(4) uint8_t image[4096], durable[4096];
    bool healthy = true, committed = true;
    unsigned commits = 0;
    EepromPlatform() { memset(image, 0xff, sizeof(image)); memset(durable, 0xff, sizeof(durable)); }
    void restart() override {}
    void fatalError() override { std::abort(); }
    uint8_t *getEepromBuffer(uint32_t size) override { assert(size == sizeof(image)); return image; }
    void commitToEeprom() override {
        ++commits;
        committed = healthy;
        if (healthy) memcpy(durable, image, sizeof(durable));
    }
    bool eepromCommitted() const override { return committed; }
};

static uint8_t loadControl(TableObject &table, std::initializer_list<uint8_t> event) {
    uint8_t data[10] = {}, state = 0xff;
    std::copy(event.begin(), event.end(), data);
    table.property(PID_LOAD_STATE_CONTROL)->write(1, 1, data);
    table.property(PID_LOAD_STATE_CONTROL)->read(1, 1, &state);
    assert(state == table.loadState());
    return state;
}

static uint8_t loadError(TableObject &table) {
    uint8_t error = 0xff;
    table.property(PID_ERROR_CODE)->read(1, 1, &error);
    return error;
}

// Allocates through ETS's "data relative allocation" control.
static uint8_t requestTable(TableObject &table, uint32_t size) {
    return loadControl(table, {LE_ADDITIONAL_LOAD_CONTROLS, 0x0B, uint8_t(size >> 24), uint8_t(size >> 16),
                               uint8_t(size >> 8), uint8_t(size), 1, 0x00});
}

static void oversizedTableTest() {
    // 0x10001 and 0xFFFFFFFD become 4 and 0 bytes when aligned in 16 bits.
    for (uint32_t size : {4097u, 0xFFFCu, 0xFFFDu, 0x10000u, 0x10001u, 0x7FFFFFFFu, 0xFFFFFFFDu, 0xFFFFFFFFu}) {
        EepromPlatform p;
        Device d(p);
        TableObject &table = d.table();
        assert(loadControl(table, {LE_START_LOADING}) == LS_LOADING);
        assert(requestTable(table, size) == LS_ERROR);
        assert(loadError(table) == E_MAX_TABLE_LENGTH_EXEEDED);
        // ETS can unload and try again with a table that fits.
        assert(loadControl(table, {LE_UNLOAD}) == LS_UNLOADED);
        assert(loadControl(table, {LE_START_LOADING}) == LS_LOADING);
        assert(requestTable(table, 6) == LS_LOADING);
        assert(loadControl(table, {LE_LOAD_COMPLETED}) == LS_LOADED);
        assert(p.commits == 1 && !d.memory().saveFailed());
    }
    // Memory used up by the other tables: refused, and nothing is damaged.
    EepromPlatform p;
    Device d(p);
    uint8_t *most = d.memory().allocMemory(3000);
    assert(most);
    assert(!d.memory().allocMemory(1500) && !d.memory().allocMemory(0) && !d.memory().allocMemory(SIZE_MAX));
    d.memory().freeMemory(most);
    assert(d.memory().allocMemory(3500) == most);
}

static void failedSaveTest() {
    EepromPlatform p;
    {
        Device d(p);
        TableObject &table = d.table();
        p.healthy = false;
        loadControl(table, {LE_START_LOADING});
        assert(requestTable(table, 6) == LS_LOADING);
        assert(loadControl(table, {LE_LOAD_COMPLETED}) == LS_ERROR);
        assert(loadError(table) == E_INSUFFICIENT_NON_VOLATILE_MEMORY && d.memory().saveFailed());
        // No heap for the save buffer: the same outcome, not the end of the device.
        p.healthy = true;
        heapExhausted = true;
        const unsigned commits = p.commits;
        loadControl(table, {LE_UNLOAD});
        loadControl(table, {LE_START_LOADING});
        assert(requestTable(table, 6) == LS_LOADING);
        assert(loadControl(table, {LE_LOAD_COMPLETED}) == LS_ERROR && p.commits == commits);
        assert(d.memory().saveFailed());
        heapExhausted = false;
        // The repeated download succeeds.
        p.healthy = true;
        assert(loadControl(table, {LE_UNLOAD}) == LS_UNLOADED);
        loadControl(table, {LE_START_LOADING});
        assert(requestTable(table, 8) == LS_LOADING);
        assert(loadControl(table, {LE_LOAD_COMPLETED}) == LS_LOADED && !d.memory().saveFailed());

        // The delayed save that follows an unload is repeated, but not forever.
        assert(loadControl(table, {LE_UNLOAD}) == LS_UNLOADED);
        const unsigned before = p.commits;
        p.healthy = false;
        for (unsigned second = 0; second < 7; ++second) { now += 1000; d.memory().loop(); }
        assert(p.commits == before + 1 && d.memory().saveFailed());
        p.healthy = true;
        for (unsigned second = 0; second < 7; ++second) { now += 1000; d.memory().loop(); }
        assert(p.commits == before + 2 && !d.memory().saveFailed());
        p.healthy = false;
        loadControl(table, {LE_START_LOADING});
        requestTable(table, 6);
        d.memory().freeMemory(d.memory().allocMemory(16));
        for (unsigned second = 0; second < 60; ++second) { now += 1000; d.memory().loop(); }
        assert(p.commits == before + 6 && d.memory().saveFailed());
    }
}

static void fatalRestartTest() {
    static_assert(std::is_trivial<FatalRestarts>::value, "a constructor would clear it at boot");
    FatalRestarts restarts;
    memset(&restarts, 0xA5, sizeof(restarts));
    assert(restarts.count() == 0); // power cycle
    memset(&restarts, 0, sizeof(restarts));
    assert(restarts.count() == 0);
    for (uint32_t count = 1; count <= 3; ++count)
        assert(restarts.add() == count && FatalRestarts::waitSeconds(count) == 0);
    uint32_t previous = 0;
    for (uint32_t count = 4; count < 100; ++count) {
        const uint32_t wait = FatalRestarts::waitSeconds(restarts.add());
        assert(restarts.count() == count && wait >= 30 && wait >= previous && wait <= 900);
        previous = wait;
    }
    assert(previous == 900 && FatalRestarts::waitSeconds(UINT32_MAX) == 900);
    restarts.set(0);
    assert(restarts.count() == 0 && restarts.add() == 1);
}

static void diagnosticFlagsTest() {
    // Real ETS descriptors: C alone (old diagnostics), C/T (window heartbeat),
    // C/R/T (fixed diagnostics). Exercise both 1-byte area ID and 1-bit fault.
    for (uint16_t flags : {0x0400, 0x4400, 0x4c00}) {
        for (uint16_t size : {0x0007, 0x0000}) {
            FakePlatform p;
            Device d(p);
            d.loadGroups(flags | size, 0xdc08);
            struct Results { unsigned success = 0, failure = 0; } results;
            d.transmittedGroupObjectCallback([](uint16_t, uint32_t, bool success, void *context) {
                auto &r = *static_cast<Results*>(context);
                if (success) ++r.success; else ++r.failure;
            }, &results);
            auto &go = d.groupObjectTable().get(1);
            // Even R-enabled diagnostics must not invent a value before init.
            d.groupValueReadIndication(1, LowPriority, NetworkLayerParameter, SecurityControl{});
            assert(d.link.sent.empty());
            const Dpt dpt = size ? DPT_Value_1_Ucount : DPT_Switch;
            assert(go.value(KNXValue(static_cast<uint8_t>(size ? 2 : 1)), dpt));
            d.sendNextGroupTelegram();
            if (flags & 0x4000) {
                assert(d.link.sent.size() == 1);
                assert(d.link.sent.back().apdu().type() == GroupValueWrite);
                d.link.confirm(0, true);
                assert(results.success == 1 && results.failure == 0);
            } else {
                assert(d.link.sent.empty());
                assert(results.success == 0 && results.failure == 1);
            }
            const size_t beforeRead = d.link.sent.size();
            d.groupValueReadIndication(1, LowPriority, NetworkLayerParameter, SecurityControl{});
            assert(d.link.sent.size() == beforeRead + ((flags & 0x0800) ? 1 : 0));
            if (flags & 0x0800) {
                assert(d.link.sent.back().apdu().type() == GroupValueResponse);
                d.link.confirm(beforeRead, true);
            }
        }
    }
}

static void enumerationCodecTest() {
    // Exercise the actual codec and GroupObject write/read paths used by the
    // firmware adapter. The former host adapter stub hid unsupported DPTs.
    for (const Dpt &dpt : {DPT_HVACMode, DPT_HVACContrMode, Dpt(20, 1)}) {
        FakePlatform platform;
        Device device(platform);
        device.loadGroups(0xdc07, 0xdc07); // 1-byte GO, C/W/R/T/U
        auto &go = device.groupObjectTable().get(1);
        const std::vector<uint8_t> values = dpt.subGroup == 102
            ? std::vector<uint8_t>{0, 1, 3, 4}
            : dpt.subGroup == 105 ? std::vector<uint8_t>{1, 3}
                                 : std::vector<uint8_t>{0, 1, 127, 255};
        for (uint8_t number : values) {
            uint8_t payload[2] = {0xa5, 0x5a};
            KNXValue decoded(static_cast<uint8_t>(0xaa));
            assert(KNX_Encode_Value(KNXValue(static_cast<float>(number)), payload, 1, dpt));
            assert(payload[0] == number && payload[1] == 0x5a);
            assert(KNX_Decode_Value(payload, 1, dpt, decoded));
            assert(static_cast<unsigned>(decoded) == number);
            assert(go.value(KNXValue(static_cast<float>(number)), dpt));
            assert(go.tryValue(decoded, dpt) && static_cast<unsigned>(decoded) == number);
            const size_t before = device.link.sent.size();
            device.sendNextGroupTelegram();
            device.sendNextGroupTelegram(); // permit the round-robin cursor to wrap
            assert(device.link.sent.size() == before + 1);
            assert(device.link.sent.back().apdu().type() == GroupValueWrite);
            assert(device.link.sent.back().apdu().data()[1] == number);
            device.link.confirm(before, true);
        }
        for (size_t length : {size_t(0), size_t(2)}) {
            uint8_t payload[2] = {0xa5, 0x5a};
            KNXValue decoded(static_cast<uint8_t>(0xaa));
            assert(!KNX_Encode_Value(KNXValue(1), payload, length, dpt));
            assert(!KNX_Decode_Value(payload, length, dpt, decoded));
            assert(payload[0] == 0xa5 && payload[1] == 0x5a);
            assert(static_cast<unsigned>(decoded) == 0xaa);
        }
        for (double number : {-1.0, 256.0, 0.5, std::numeric_limits<double>::quiet_NaN(),
                              std::numeric_limits<double>::infinity()}) {
            uint8_t payload = 0xa5;
            assert(!KNX_Encode_Value(KNXValue(number), &payload, 1, dpt));
            assert(payload == 0xa5);
        }
        KNXValue decoded(static_cast<uint8_t>(0xaa));
        assert(!KNX_Encode_Value(KNXValue(1), nullptr, 1, dpt));
        assert(!KNX_Decode_Value(nullptr, 1, dpt, decoded));
    }
}

int main() {
    groupValueQuarantineTest();
    associationDescriptionTest();
    memoryTest();
    oversizedTableTest();
    failedSaveTest();
    fatalRestartTest();
    diagnosticFlagsTest();
    enumerationCodecTest();
    FakePlatform p;
    Device d(p);
    auto &table = d.table();
    uint8_t count = 1;
    uint8_t countBuffer[2] = {0xff,0xff};
    table.readProperty(PID_MCB_TABLE, 0, count, countBuffer);
    assert(count == 1 && countBuffer[0] == 0 && countBuffer[1] == 1);
    uint8_t mcb[8] = {};
    count = 1; table.readProperty(PID_MCB_TABLE, 1, count, mcb); assert(count == 0);
    d.loadGroups();
    // Exercise the actual standard and extended management response workspaces,
    // including their two-byte index-zero allocation and rejected element counts.
    for (uint16_t start : {0,1,2,4095}) for (uint8_t requested : {0,1,2,15,255}) {
        d.propertyValueReadIndication(LowPriority, NetworkLayerParameter, 0x1101,
            SecurityControl{}, 1, PID_MCB_TABLE, requested, start);
        d.propertyValueExtReadIndication(LowPriority, NetworkLayerParameter, 0x1101,
            SecurityControl{}, OT_ADDR_TABLE, 1, PID_MCB_TABLE, requested, start);
    }
    d.link.sent.clear();
    for (uint16_t start : {0,1,2,65535}) for (uint8_t requested : {0,1,2,255}) {
        count = requested;
        table.readProperty(PID_MCB_TABLE, start, count, mcb);
        assert(count == ((requested == 1 && start <= 1) ? 1 : 0));
    }
    count = 1; table.readProperty(PID_MCB_TABLE, 1, count, mcb);
    assert(getInt(mcb) == 6);

    unsigned received = 0, confirmed = 0;
    d.receivedGroupObjectCallback([](GroupObject&, void *p) { ++*static_cast<unsigned*>(p); }, &received);
    d.transmittedGroupObjectCallback([](uint16_t, uint32_t, bool, void *p) { ++*static_cast<unsigned*>(p); }, &confirmed);
    auto &go = d.groupObjectTable().get(1);
    assert(go.value(KNXValue(21.0f), DPT_Value_Temp));
    d.sendNextGroupTelegram();
    assert(d.link.sent.size() == 1 && received == 0);
    const uint32_t first = go.revision();
    assert(go.value(KNXValue(22.0f), DPT_Value_Temp));
    d.sendNextGroupTelegram();
    assert(d.link.sent.size() == 1); // Serialized until the old confirmation arrives.
    d.link.confirm(0, true);
    assert(go.commFlag() == WriteRequest && go.revision() != first);
    d.sendNextGroupTelegram(); d.sendNextGroupTelegram();
    assert(d.link.sent.size() == 2);
    d.busWrite(1, 23.0f);
    assert(received == 1 && (float)go.value(DPT_Value_Temp) == 23.0f);
    d.link.confirm(1, false);
    assert(go.commFlag() == Updated && (float)go.value(DPT_Value_Temp) == 23.0f && confirmed == 2);
    go.value(KNXValue(24.0f), DPT_Value_Temp);
    d.busWrite(1, 25.0f);
    d.sendNextGroupTelegram(); d.sendNextGroupTelegram();
    assert(d.link.sent.size() == 2 && received == 2);
    d.link.reject = true;
    go.value(KNXValue(26.0f), DPT_Value_Temp);
    d.sendNextGroupTelegram(); d.sendNextGroupTelegram();
    assert(go.commFlag() == Error && confirmed == 3);
}
