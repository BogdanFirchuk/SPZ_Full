#pragma once

#include <cstdint>
#include <QString>

constexpr std::uint16_t kPe32Magic = 0x10b;
constexpr std::uint16_t kPe32PlusMagic = 0x20b;
constexpr std::uint32_t kPeSignature = 0x00004550; // "PE\0\0" in little-endian
constexpr std::size_t kCoffFileHeaderSize = 20;
constexpr std::size_t kSectionHeaderSize = 40;

struct CoffFileHeaderInfo
{
    std::uint16_t machine = 0;
    std::uint16_t numberOfSections = 0;
    std::uint32_t timeDateStamp = 0;
    std::uint32_t pointerToSymbolTable = 0;
    std::uint32_t numberOfSymbols = 0;
    std::uint16_t sizeOfOptionalHeader = 0;
    std::uint16_t characteristics = 0;
};

struct DataDirectoryInfo
{
    QString name;
    std::uint32_t virtualAddress = 0;
    std::uint32_t size = 0;
};

struct OptionalHeaderInfo
{
    bool present = false;
    bool isPe32Plus = false;
    std::uint16_t magic = 0;
    std::uint32_t addressOfEntryPoint = 0;
    std::uint64_t imageBase = 0;
    std::uint32_t sectionAlignment = 0;
    std::uint32_t fileAlignment = 0;
    std::uint32_t sizeOfImage = 0;
    std::uint32_t sizeOfHeaders = 0;
    std::uint16_t subsystem = 0;
    std::uint32_t numberOfRvaAndSizes = 0;
};

struct SectionHeaderInfo
{
    QString name;
    std::uint32_t virtualSize = 0;
    std::uint32_t virtualAddress = 0;
    std::uint32_t sizeOfRawData = 0;
    std::uint32_t pointerToRawData = 0;
    std::uint32_t pointerToRelocations = 0;
    std::uint32_t pointerToLinenumbers = 0;
    std::uint16_t numberOfRelocations = 0;
    std::uint16_t numberOfLinenumbers = 0;
    std::uint32_t characteristics = 0;
};

