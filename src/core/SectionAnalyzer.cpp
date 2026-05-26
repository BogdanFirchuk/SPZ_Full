#include "SectionAnalyzer.h"

#include "ParsedModule.h"

QStringList SectionAnalyzer::decodeCharacteristics(std::uint32_t characteristics)
{
    QStringList flags;
    if (characteristics & 0x00000020) {
        flags << "CODE";
    }
    if (characteristics & 0x00000040) {
        flags << "INIT_DATA";
    }
    if (characteristics & 0x00000080) {
        flags << "UNINIT_DATA";
    }
    if (characteristics & 0x40000000) {
        flags << "READ";
    }
    if (characteristics & 0x80000000) {
        flags << "WRITE";
    }
    if (characteristics & 0x20000000) {
        flags << "EXECUTE";
    }
    return flags;
}

QStringList SectionAnalyzer::decodeCoffCharacteristics(std::uint16_t characteristics)
{
    QStringList flags;
    if (characteristics & 0x0001) flags << "RELOCS_STRIPPED";
    if (characteristics & 0x0002) flags << "EXECUTABLE_IMAGE";
    if (characteristics & 0x0004) flags << "LINE_NUMS_STRIPPED";
    if (characteristics & 0x0008) flags << "LOCAL_SYMS_STRIPPED";
    if (characteristics & 0x0020) flags << "LARGE_ADDRESS_AWARE";
    if (characteristics & 0x0100) flags << "32BIT_MACHINE";
    if (characteristics & 0x0200) flags << "DEBUG_STRIPPED";
    if (characteristics & 0x1000) flags << "SYSTEM";
    if (characteristics & 0x2000) flags << "DLL";
    if (characteristics & 0x4000) flags << "UP_SYSTEM_ONLY";
    return flags;
}

QString SectionAnalyzer::sectionPurpose(std::uint32_t characteristics, const QString& name)
{
    if (characteristics & 0x00000020) {
        return "Code";
    }
    if (name == ".rsrc") {
        return "Resources";
    }
    if (name == ".reloc") {
        return "Relocations";
    }
    if (characteristics & 0x80000000) {
        return "Writable data";
    }
    if (characteristics & 0x00000040) {
        return "Read-only data";
    }
    if (characteristics & 0x00000080) {
        return "Uninitialized data";
    }
    return "Section data";
}

QString SectionAnalyzer::machineToString(std::uint16_t machine)
{
    switch (machine) {
    case 0x014c: return "x86";
    case 0x8664: return "x64";
    case 0x01c0: return "ARM";
    case 0xaa64: return "ARM64";
    default: return QString("Unknown (0x%1)").arg(machine, 4, 16, QLatin1Char('0')).toUpper();
    }
}

QString SectionAnalyzer::subsystemToString(std::uint16_t subsystem)
{
    switch (subsystem) {
    case 1: return "Native";
    case 2: return "Windows GUI";
    case 3: return "Windows CUI";
    case 5: return "OS/2 CUI";
    case 7: return "POSIX CUI";
    case 9: return "Windows CE GUI";
    case 10: return "EFI Application";
    case 11: return "EFI Boot Service Driver";
    case 12: return "EFI Runtime Driver";
    case 13: return "EFI ROM";
    case 14: return "Xbox";
    case 16: return "Windows Boot Application";
    default: return QString("Unknown (%1)").arg(subsystem);
    }
}

QString SectionAnalyzer::moduleTypeToString(int typeValue)
{
    const auto type = static_cast<ModuleType>(typeValue);
    switch (type) {
    case ModuleType::CoffObject: return "COFF object file";
    case ModuleType::Pe32: return "PE32 executable image";
    case ModuleType::Pe32Plus: return "PE32+ executable image";
    case ModuleType::Unknown:
    default: return "Unknown or corrupted file";
    }
}
