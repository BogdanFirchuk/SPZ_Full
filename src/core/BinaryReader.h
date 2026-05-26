#pragma once

#include <QByteArray>
#include <QString>

#include <cstdint>

class BinaryReader
{
public:
    explicit BinaryReader(const QByteArray& data);

    qsizetype size() const;
    bool canRead(std::uint64_t offset, std::uint64_t byteCount) const;

    bool readUInt8(std::uint64_t offset, std::uint8_t& value) const;
    bool readUInt16(std::uint64_t offset, std::uint16_t& value) const;
    bool readUInt32(std::uint64_t offset, std::uint32_t& value) const;
    bool readUInt64(std::uint64_t offset, std::uint64_t& value) const;
    bool readBytes(std::uint64_t offset, std::uint64_t byteCount, QByteArray& bytes) const;
    QString readFixedAscii(std::uint64_t offset, std::uint64_t byteCount) const;

private:
    const QByteArray& m_data;
};

