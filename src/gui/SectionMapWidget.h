#pragma once

#include "core/ParsedModule.h"

#include <QWidget>

class SectionMapWidget : public QWidget
{
    Q_OBJECT

public:
    explicit SectionMapWidget(QWidget* parent = nullptr);

    void setModule(const ParsedModule& module);
    void clearMap();

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    ParsedModule m_module;
    bool m_hasModule = false;
};

