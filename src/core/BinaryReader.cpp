#include "BinaryReader.h"

BinaryReader::BinaryReader(const QByteArray& data)
    : m_data(data)
{
}

qsizetype BinaryReader::size() const
{
    return m_data.size();
}

bool BinaryReader::canRead(std::uint64_t offset, std::uint64_t byteCount) const
{
    const auto dataSize = static_cast<std::uint64_t>(m_data.size());
    return offset <= dataSize && byteCount <= dataSize - offset;
}

bool BinaryReader::readUInt8(std::uint64_t offset, std::uint8_t& value) const
{
    if (!canRead(offset, 1)) {
        return false;
    }
    value = static_cast<std::uint8_t>(m_data.at(static_cast<qsizetype>(offset)));
    return true;
}

bool BinaryReader::readUInt16(std::uint64_t offset, std::uint16_t& value) const
{
    if (!canRead(offset, 2)) {
        return false;
    }
    const auto p = reinterpret_cast<const unsigned char*>(m_data.constData() + offset);
    value = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
    return true;
}

bool BinaryReader::readUInt32(std::uint64_t offset, std::uint32_t& value) const
{
    if (!canRead(offset, 4)) {
        return false;
    }
    const auto p = reinterpret_cast<const unsigned char*>(m_data.constData() + offset);
    value = static_cast<std::uint32_t>(p[0])
        | (static_cast<std::uint32_t>(p[1]) << 8)
        | (static_cast<std::uint32_t>(p[2]) << 16)
        | (static_cast<std::uint32_t>(p[3]) << 24);
    return true;
}

bool BinaryReader::readUInt64(std::uint64_t offset, std::uint64_t& value) const
{
    std::uint32_t low = 0;
    std::uint32_t high = 0;
    if (!readUInt32(offset, low) || !readUInt32(offset + 4, high)) {
        return false;
    }
    value = static_cast<std::uint64_t>(low) | (static_cast<std::uint64_t>(high) << 32);
    return true;
}

bool BinaryReader::readBytes(std::uint64_t offset, std::uint64_t byteCount, QByteArray& bytes) const
{
    if (!canRead(offset, byteCount)) {
        return false;
    }
    bytes = QByteArray(m_data.constData() + offset, static_cast<qsizetype>(byteCount));
    return true;
}

QString BinaryReader::readFixedAscii(std::uint64_t offset, std::uint64_t byteCount) const
{
    if (!canRead(offset, byteCount)) {
        return {};
    }

    QByteArray bytes(m_data.constData() + offset, static_cast<qsizetype>(byteCount));
    const int zeroIndex = bytes.indexOf('\0');
    if (zeroIndex >= 0) {
        bytes.truncate(zeroIndex);
    }
    return QString::fromLatin1(bytes);
}

