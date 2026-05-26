#include "MainWindow.h"

#include "HexViewWidget.h"
#include "SectionMapWidget.h"
#include "core/BinaryReader.h"
#include "core/PeParser.h"
#include "core/ReportExporter.h"
#include "core/SectionAnalyzer.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QGridLayout>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QLabel>
#include <QMenuBar>
#include <QMessageBox>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace {
QString hexValue(std::uint64_t value, int width = 0)
{
    return QString("0x%1").arg(value, width, 16, QLatin1Char('0')).toUpper();
}

QString severityText(ValidationSeverity severity)
{
    switch (severity) {
    case ValidationSeverity::Info: return "Info";
    case ValidationSeverity::Warning: return "Warning";
    case ValidationSeverity::Error: return "Error";
    }
    return "Unknown";
}

QString presentText(const DataDirectoryInfo& directory)
{
    return directory.virtualAddress == 0 || directory.size == 0 ? "empty" : "present";
}

QLabel* makeLensValue(const QString& title, QWidget* parent)
{
    auto* wrapper = new QLabel(parent);
    wrapper->setObjectName("lensValue");
    wrapper->setText(QString("%1\n-").arg(title));
    wrapper->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return wrapper;
}

QLabel* makeCommandChip(const QString& text, QWidget* parent)
{
    auto* chip = new QLabel(text, parent);
    chip->setObjectName("commandChip");
    return chip;
}
}

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
{
    setWindowTitle("COFF Module Viewer");
    resize(1360, 840);
    createActions();
    createLayout();
    applyTheme();
    statusBar()->showMessage("Готово. Відкрийте .obj, .lib, .exe, .dll або .sys файл.");
}

void MainWindow::createActions()
{
    auto* fileMenu = menuBar()->addMenu("Файл");

    auto* openAction = fileMenu->addAction("Відкрити");
    connect(openAction, &QAction::triggered, this, &MainWindow::openFile);

    fileMenu->addSeparator();
    auto* exportTxtAction = fileMenu->addAction("Експорт TXT");
    connect(exportTxtAction, &QAction::triggered, this, &MainWindow::exportTxt);

    auto* exportJsonAction = fileMenu->addAction("Експорт JSON");
    connect(exportJsonAction, &QAction::triggered, this, &MainWindow::exportJson);

    fileMenu->addSeparator();
    auto* exitAction = fileMenu->addAction("Вихід");
    connect(exitAction, &QAction::triggered, qApp, &QApplication::quit);

    auto* helpMenu = menuBar()->addMenu("Довідка");
    auto* aboutAction = helpMenu->addAction("Про програму");
    connect(aboutAction, &QAction::triggered, this, &MainWindow::showAbout);
}

void MainWindow::createLayout()
{
    auto* root = new QWidget(this);
    auto* rootLayout = new QVBoxLayout(root);
    rootLayout->setContentsMargins(12, 10, 12, 8);
    rootLayout->setSpacing(10);

    auto* commandBar = new QFrame(root);
    commandBar->setObjectName("commandBar");
    auto* commandLayout = new QHBoxLayout(commandBar);
    commandLayout->setContentsMargins(14, 10, 14, 10);
    commandLayout->setSpacing(10);

    auto* product = new QLabel("COFF//PE WORKBENCH", commandBar);
    product->setObjectName("productMark");
    auto* sub = new QLabel("headers :: sections :: imports :: exports :: hex", commandBar);
    sub->setObjectName("productSub");

    auto* titleBox = new QVBoxLayout;
    titleBox->setSpacing(1);
    titleBox->addWidget(product);
    titleBox->addWidget(sub);

    auto* openButton = new QPushButton("OPEN MODULE", commandBar);
    openButton->setObjectName("primaryButton");
    connect(openButton, &QPushButton::clicked, this, &MainWindow::openFile);

    commandLayout->addLayout(titleBox);
    commandLayout->addSpacing(20);
    commandLayout->addWidget(makeCommandChip("MZ", commandBar));
    commandLayout->addWidget(makeCommandChip("PE\\0\\0", commandBar));
    commandLayout->addWidget(makeCommandChip("COFF", commandBar));
    commandLayout->addWidget(makeCommandChip("RVA->RAW", commandBar));
    commandLayout->addStretch();
    commandLayout->addWidget(openButton);
    rootLayout->addWidget(commandBar);

    auto* workspace = new QSplitter(root);
    workspace->setOrientation(Qt::Horizontal);

    auto* lensPanel = new QFrame(workspace);
    lensPanel->setObjectName("lensPanel");
    auto* lensLayout = new QVBoxLayout(lensPanel);
    lensLayout->setContentsMargins(12, 12, 12, 12);
    lensLayout->setSpacing(10);

    auto* lensTitle = new QLabel("FILE LENS", lensPanel);
    lensTitle->setObjectName("panelTitle");
    lensLayout->addWidget(lensTitle);

    m_fileNameLabel = makeLensValue("FILE", lensPanel);
    m_typeLabel = makeLensValue("TYPE", lensPanel);
    m_machineLabel = makeLensValue("MACHINE", lensPanel);
    m_sectionsLabel = makeLensValue("SECTIONS", lensPanel);
    m_validationLabel = makeLensValue("VALIDATION", lensPanel);
    lensLayout->addWidget(m_fileNameLabel);
    lensLayout->addWidget(m_typeLabel);
    lensLayout->addWidget(m_machineLabel);
    lensLayout->addWidget(m_sectionsLabel);
    lensLayout->addWidget(m_validationLabel);

    auto* treeTitle = new QLabel("STRUCTURE TRACE", lensPanel);
    treeTitle->setObjectName("panelTitle");
    lensLayout->addWidget(treeTitle);

    m_tree = new QTreeWidget(lensPanel);
    m_tree->setHeaderHidden(true);
    lensLayout->addWidget(m_tree, 1);

    m_tabs = new QTabWidget(workspace);
    m_tabs->setTabPosition(QTabWidget::North);
    m_tabs->setDocumentMode(true);

    m_headerTable = createTable({"Field", "Value"});
    m_headerTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
    m_headerTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_headerTable->setColumnWidth(0, 300);
    m_validationTable = createTable({"Level", "Message"});
    m_directoryTable = createTable({"Directory", "Status", "RVA", "Size"});
    m_directoryTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_directoryTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
    m_directoryTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
    m_directoryTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
    m_directoryTable->setColumnWidth(1, 90);
    m_directoryTable->setColumnWidth(2, 120);
    m_directoryTable->setColumnWidth(3, 120);
    m_importTable = createTable({"DLL", "Symbol", "Hint", "Import type"});
    m_exportTable = createTable({"Name", "Ordinal", "RVA"});
    m_hexView = new HexViewWidget(m_tabs);

    m_tabs->addTab(createOverviewTab(), "OVERVIEW");
    m_tabs->addTab(m_headerTable, "HEADERS");
    m_tabs->addTab(createSectionsTab(), "SECTIONS");
    m_tabs->addTab(m_hexView, "HEX");
    m_tabs->addTab(m_importTable, "IMPORTS");
    m_tabs->addTab(m_exportTable, "EXPORTS");
    m_tabs->addTab(m_validationTable, "VALIDATE");

    workspace->addWidget(lensPanel);
    workspace->addWidget(m_tabs);
    workspace->setStretchFactor(0, 0);
    workspace->setStretchFactor(1, 1);
    workspace->setSizes({330, 1000});
    rootLayout->addWidget(workspace, 1);
    setCentralWidget(root);
}

QWidget* MainWindow::createOverviewTab()
{
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 14, 14, 14);
    layout->setSpacing(12);

    auto* mapFrame = new QFrame(page);
    mapFrame->setObjectName("panelFrame");
    auto* mapLayout = new QVBoxLayout(mapFrame);
    mapLayout->setContentsMargins(12, 12, 12, 12);
    auto* mapTitle = new QLabel("RAW FILE TOPOLOGY", mapFrame);
    mapTitle->setObjectName("panelTitle");
    m_sectionMap = new SectionMapWidget(mapFrame);
    mapLayout->addWidget(mapTitle);
    mapLayout->addWidget(m_sectionMap);

    auto* dirFrame = new QFrame(page);
    dirFrame->setObjectName("panelFrame");
    auto* dirLayout = new QVBoxLayout(dirFrame);
    dirLayout->setContentsMargins(12, 12, 12, 12);
    auto* dirTitle = new QLabel("DATA DIRECTORIES", dirFrame);
    dirTitle->setObjectName("panelTitle");
    dirLayout->addWidget(dirTitle);
    dirLayout->addWidget(m_directoryTable);

    layout->addWidget(mapFrame);
    layout->addWidget(dirFrame, 1);
    return page;
}

QWidget* MainWindow::createSectionsTab()
{
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 14, 14, 14);
    layout->setSpacing(12);

    m_sectionTable = createTable({
        "Name", "Purpose", "RVA", "Virtual\nSize", "Raw\nOffset", "Raw\nSize", "Chars", "Flags"
    });
    const QStringList fullHeaders = {
        "Section name", "Decoded section purpose", "VirtualAddress", "VirtualSize",
        "PointerToRawData", "SizeOfRawData", "Characteristics", "Decoded Characteristics"
    };
    for (int i = 0; i < fullHeaders.size(); ++i) {
        m_sectionTable->horizontalHeaderItem(i)->setToolTip(fullHeaders.at(i));
    }
    m_sectionTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_sectionTable->horizontalHeader()->setMinimumHeight(48);
    connect(m_sectionTable, &QTableWidget::itemSelectionChanged, this, &MainWindow::sectionSelectionChanged);

    auto* detailFrame = new QFrame(page);
    detailFrame->setObjectName("panelFrame");
    auto* detailLayout = new QVBoxLayout(detailFrame);
    detailLayout->setContentsMargins(12, 12, 12, 12);
    auto* detailTitle = new QLabel("SELECTED SECTION INSPECTOR", detailFrame);
    detailTitle->setObjectName("panelTitle");
    m_sectionDetailTable = createTable({"Field", "Value"});
    m_sectionDetailTable->setMaximumHeight(190);
    detailLayout->addWidget(detailTitle);
    detailLayout->addWidget(m_sectionDetailTable);

    layout->addWidget(m_sectionTable, 1);
    layout->addWidget(detailFrame);
    return page;
}

QTableWidget* MainWindow::createTable(const QStringList& headers)
{
    auto* table = new QTableWidget;
    table->setColumnCount(headers.size());
    table->setHorizontalHeaderLabels(headers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignCenter);
    table->verticalHeader()->setVisible(false);
    table->setAlternatingRowColors(true);
    table->setWordWrap(true);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    return table;
}

void MainWindow::applyTheme()
{
    qApp->setStyleSheet(R"(
        QMainWindow, QWidget {
            background: #080A0F;
            color: #E7ECEF;
            font-family: "Segoe UI";
            font-size: 10pt;
        }
        QMenuBar, QMenu {
            background: #080A0F;
            color: #D8DEE9;
        }
        QMenuBar::item:selected, QMenu::item:selected {
            background: #18202B;
        }
        #commandBar {
            background: #0D1117;
            border: 1px solid #263241;
            border-left: 4px solid #00D4FF;
            border-radius: 10px;
        }
        #productMark {
            color: #F8FAFC;
            font-size: 17pt;
            font-weight: 800;
            letter-spacing: 0px;
        }
        #productSub {
            color: #8EA3B7;
            font-size: 9pt;
        }
        #commandChip {
            background: #101820;
            color: #7DD3FC;
            border: 1px solid #1E3A4C;
            border-radius: 6px;
            padding: 6px 9px;
            font-family: Consolas, "Cascadia Mono";
            font-weight: 700;
        }
        #primaryButton {
            background: #00D4FF;
            color: #071018;
            border: 0;
            border-radius: 8px;
            padding: 10px 18px;
            font-weight: 800;
        }
        #primaryButton:hover {
            background: #38E8FF;
        }
        #lensPanel, #panelFrame {
            background: #0D1117;
            border: 1px solid #263241;
            border-radius: 10px;
        }
        #panelTitle {
            color: #FACC15;
            font-size: 9pt;
            font-weight: 800;
            letter-spacing: 0px;
        }
        #lensValue {
            background: #101820;
            color: #E7ECEF;
            border: 1px solid #1E2935;
            border-radius: 7px;
            padding: 8px;
            font-family: Consolas, "Cascadia Mono";
        }
        QTreeWidget, QTableWidget, QPlainTextEdit {
            background: #0B1018;
            alternate-background-color: #0F1720;
            color: #E7ECEF;
            border: 1px solid #263241;
            border-radius: 8px;
            gridline-color: #1F2937;
            selection-background-color: #123B4A;
            selection-color: #F8FAFC;
            font-family: "Segoe UI";
        }
        QPlainTextEdit {
            font-family: Consolas, "Cascadia Mono";
            color: #BDF7FF;
        }
        QHeaderView::section {
            background: #111B26;
            color: #FACC15;
            border: 0;
            border-right: 1px solid #283545;
            border-bottom: 1px solid #283545;
            padding: 7px;
            font-weight: 800;
        }
        QTabWidget::pane {
            border: 1px solid #263241;
            border-radius: 10px;
            background: #0D1117;
        }
        QTabBar::tab {
            background: #0B1018;
            color: #8EA3B7;
            border: 1px solid #263241;
            border-bottom: 0;
            border-top-left-radius: 7px;
            border-top-right-radius: 7px;
            padding: 9px 16px;
            margin-right: 3px;
            min-width: 76px;
            font-weight: 800;
        }
        QTabBar::tab:selected {
            background: #122230;
            color: #00D4FF;
            border-top: 3px solid #FACC15;
        }
        QSplitter::handle {
            background: #080A0F;
            width: 8px;
        }
        QScrollBar:vertical, QScrollBar:horizontal {
            background: #0B1018;
            border: 0;
        }
        QScrollBar::handle {
            background: #263241;
            border-radius: 4px;
        }
        QStatusBar {
            background: #080A0F;
            color: #8EA3B7;
        }
    )");
}

void MainWindow::openFile()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        "Відкрити COFF/PE файл",
        QString(),
        "COFF/PE files (*.obj *.lib *.exe *.dll *.sys);;All files (*.*)");

    if (!filePath.isEmpty()) {
        loadFile(filePath);
    }
}

void MainWindow::loadFile(const QString& filePath)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::critical(this, "Помилка", "Не вдалося відкрити файл: " + file.errorString());
        return;
    }

    const QByteArray data = file.readAll();
    PeParser parser;
    m_module = parser.parse(filePath, data);
    m_hasModule = true;
    refreshUi();

    statusBar()->showMessage(QString("%1 | %2 | %3 bytes")
        .arg(filePath, SectionAnalyzer::moduleTypeToString(static_cast<int>(m_module.type)))
        .arg(m_module.fileSize));
}

void MainWindow::refreshUi()
{
    populateTree();
    populateOverview();
    populateHeaders();
    populateDirectories();
    populateSections();
    populateImports();
    populateExports();
    populateValidation();
    m_hexView->clearView();
    if (m_sectionMap) {
        m_sectionMap->setModule(m_module);
    }
}

void MainWindow::populateOverview()
{
    if (!m_hasModule) {
        return;
    }

    const QFileInfo info(m_module.filePath);
    m_fileNameLabel->setText(QString("FILE\n%1").arg(info.fileName()));
    m_typeLabel->setText(QString("TYPE\n%1").arg(SectionAnalyzer::moduleTypeToString(static_cast<int>(m_module.type))));
    m_machineLabel->setText(QString("MACHINE\n%1").arg(SectionAnalyzer::machineToString(m_module.coffHeader.machine)));
    m_sectionsLabel->setText(QString("SECTIONS\n%1").arg(m_module.sections.size()));
    m_validationLabel->setText(QString("VALIDATION\n%1").arg(m_module.hasErrors() ? "ERRORS" : "OK"));
}

void MainWindow::populateTree()
{
    m_tree->clear();
    if (!m_hasModule) {
        return;
    }

    auto* root = new QTreeWidgetItem(m_tree, {SectionAnalyzer::moduleTypeToString(static_cast<int>(m_module.type))});
    if (m_module.hasDosHeader) {
        root->addChild(new QTreeWidgetItem({"DOS Header"}));
    }
    if (m_module.hasPeSignature) {
        root->addChild(new QTreeWidgetItem({QString("PE Signature @ %1").arg(hexValue(m_module.peOffset))}));
    }
    root->addChild(new QTreeWidgetItem({"COFF File Header"}));
    if (m_module.optionalHeader.present) {
        root->addChild(new QTreeWidgetItem({"Optional Header"}));
    }
    if (!m_module.dataDirectories.isEmpty()) {
        auto* dirs = new QTreeWidgetItem({"Data Directories"});
        for (const auto& dir : m_module.dataDirectories) {
            dirs->addChild(new QTreeWidgetItem({QString("%1: %2").arg(dir.name, presentText(dir))}));
        }
        root->addChild(dirs);
    }
    auto* sections = new QTreeWidgetItem({"Sections"});
    for (const auto& section : m_module.sections) {
        sections->addChild(new QTreeWidgetItem({QString("%1 (%2)")
            .arg(section.name, SectionAnalyzer::sectionPurpose(section.characteristics, section.name))}));
    }
    root->addChild(sections);
    if (!m_module.imports.isEmpty()) {
        root->addChild(new QTreeWidgetItem({QString("Imports (%1)").arg(m_module.imports.size())}));
    }
    if (!m_module.exports.isEmpty()) {
        root->addChild(new QTreeWidgetItem({QString("Exports (%1)").arg(m_module.exports.size())}));
    }
    m_tree->expandAll();
}

void MainWindow::populateHeaders()
{
    m_headerTable->setRowCount(0);
    if (!m_hasModule) {
        return;
    }

    addHeaderRow("Machine", SectionAnalyzer::machineToString(m_module.coffHeader.machine));
    addHeaderRow("NumberOfSections", QString::number(m_module.coffHeader.numberOfSections));
    addHeaderRow("TimeDateStamp", hexValue(m_module.coffHeader.timeDateStamp));
    addHeaderRow("PointerToSymbolTable", hexValue(m_module.coffHeader.pointerToSymbolTable));
    addHeaderRow("NumberOfSymbols", QString::number(m_module.coffHeader.numberOfSymbols));
    addHeaderRow("SizeOfOptionalHeader", QString::number(m_module.coffHeader.sizeOfOptionalHeader));
    addHeaderRow("Characteristics", hexValue(m_module.coffHeader.characteristics, 4));
    addHeaderRow("Characteristics decoded", SectionAnalyzer::decodeCoffCharacteristics(m_module.coffHeader.characteristics).join(", "));

    if (m_module.optionalHeader.present) {
        addHeaderRow("Optional.Magic", hexValue(m_module.optionalHeader.magic, 4));
        addHeaderRow("Optional.AddressOfEntryPoint", hexValue(m_module.optionalHeader.addressOfEntryPoint));
        addHeaderRow("Optional.ImageBase", hexValue(m_module.optionalHeader.imageBase));
        addHeaderRow("Optional.SectionAlignment", hexValue(m_module.optionalHeader.sectionAlignment));
        addHeaderRow("Optional.FileAlignment", hexValue(m_module.optionalHeader.fileAlignment));
        addHeaderRow("Optional.SizeOfImage", hexValue(m_module.optionalHeader.sizeOfImage));
        addHeaderRow("Optional.SizeOfHeaders", hexValue(m_module.optionalHeader.sizeOfHeaders));
        addHeaderRow("Optional.Subsystem", SectionAnalyzer::subsystemToString(m_module.optionalHeader.subsystem));
        addHeaderRow("Optional.NumberOfRvaAndSizes", QString::number(m_module.optionalHeader.numberOfRvaAndSizes));
    }
}

void MainWindow::addHeaderRow(const QString& name, const QString& value)
{
    const int row = m_headerTable->rowCount();
    m_headerTable->insertRow(row);
    m_headerTable->setItem(row, 0, new QTableWidgetItem(name));
    m_headerTable->setItem(row, 1, new QTableWidgetItem(value));
}

void MainWindow::populateDirectories()
{
    m_directoryTable->setRowCount(m_module.dataDirectories.size());
    for (int row = 0; row < m_module.dataDirectories.size(); ++row) {
        const auto& dir = m_module.dataDirectories.at(row);
        const QStringList values = {dir.name, presentText(dir), hexValue(dir.virtualAddress), hexValue(dir.size)};
        for (int col = 0; col < values.size(); ++col) {
            auto* item = new QTableWidgetItem(values.at(col));
            item->setToolTip(values.at(col));
            m_directoryTable->setItem(row, col, item);
        }
    }
}

void MainWindow::populateSections()
{
    m_sectionTable->setRowCount(m_module.sections.size());
    for (int i = 0; i < m_module.sections.size(); ++i) {
        addSectionRow(i, m_module.sections.at(i));
    }
    if (!m_module.sections.isEmpty()) {
        m_sectionTable->selectRow(0);
        updateSectionDetails(0);
    } else {
        m_sectionDetailTable->setRowCount(0);
    }
}

void MainWindow::addSectionRow(int row, const SectionHeaderInfo& section)
{
    const QStringList values = {
        section.name,
        SectionAnalyzer::sectionPurpose(section.characteristics, section.name),
        hexValue(section.virtualAddress),
        hexValue(section.virtualSize),
        hexValue(section.pointerToRawData),
        hexValue(section.sizeOfRawData),
        hexValue(section.characteristics),
        SectionAnalyzer::decodeCharacteristics(section.characteristics).join(", ")
    };

    for (int col = 0; col < values.size(); ++col) {
        auto* item = new QTableWidgetItem(values.at(col));
        item->setToolTip(values.at(col));
        m_sectionTable->setItem(row, col, item);
    }
}

void MainWindow::updateSectionDetails(int row)
{
    m_sectionDetailTable->setRowCount(0);
    if (row < 0 || row >= m_module.sections.size()) {
        return;
    }

    const auto& section = m_module.sections.at(row);
    addDetailRow("Name", section.name);
    addDetailRow("Purpose", SectionAnalyzer::sectionPurpose(section.characteristics, section.name));
    addDetailRow("Virtual range", QString("%1 - %2")
        .arg(hexValue(section.virtualAddress),
             hexValue(static_cast<std::uint64_t>(section.virtualAddress) + section.virtualSize)));
    addDetailRow("Raw range", QString("%1 - %2")
        .arg(hexValue(section.pointerToRawData),
             hexValue(static_cast<std::uint64_t>(section.pointerToRawData) + section.sizeOfRawData)));
    addDetailRow("Relocations", QString("offset %1, count %2")
        .arg(hexValue(section.pointerToRelocations))
        .arg(section.numberOfRelocations));
    addDetailRow("Line numbers", QString("offset %1, count %2")
        .arg(hexValue(section.pointerToLinenumbers))
        .arg(section.numberOfLinenumbers));
    addDetailRow("Flags", SectionAnalyzer::decodeCharacteristics(section.characteristics).join(", "));
}

void MainWindow::addDetailRow(const QString& name, const QString& value)
{
    const int row = m_sectionDetailTable->rowCount();
    m_sectionDetailTable->insertRow(row);
    m_sectionDetailTable->setItem(row, 0, new QTableWidgetItem(name));
    m_sectionDetailTable->setItem(row, 1, new QTableWidgetItem(value));
}

void MainWindow::populateImports()
{
    m_importTable->setRowCount(m_module.imports.size());
    for (int row = 0; row < m_module.imports.size(); ++row) {
        const auto& importInfo = m_module.imports.at(row);
        const QStringList values = {
            importInfo.library,
            importInfo.symbol,
            QString::number(importInfo.hint),
            importInfo.importByOrdinal ? "Ordinal" : "Name"
        };
        for (int col = 0; col < values.size(); ++col) {
            m_importTable->setItem(row, col, new QTableWidgetItem(values.at(col)));
        }
    }
}

void MainWindow::populateExports()
{
    m_exportTable->setRowCount(m_module.exports.size());
    for (int row = 0; row < m_module.exports.size(); ++row) {
        const auto& exportInfo = m_module.exports.at(row);
        const QStringList values = {
            exportInfo.name,
            QString::number(exportInfo.ordinal),
            hexValue(exportInfo.rva)
        };
        for (int col = 0; col < values.size(); ++col) {
            m_exportTable->setItem(row, col, new QTableWidgetItem(values.at(col)));
        }
    }
}

void MainWindow::populateValidation()
{
    m_validationTable->setRowCount(m_module.messages.size());
    for (int row = 0; row < m_module.messages.size(); ++row) {
        const auto& message = m_module.messages.at(row);
        m_validationTable->setItem(row, 0, new QTableWidgetItem(severityText(message.severity)));
        m_validationTable->setItem(row, 1, new QTableWidgetItem(message.text));
    }
}

void MainWindow::sectionSelectionChanged()
{
    const auto selected = m_sectionTable->selectionModel()->selectedRows();
    if (selected.isEmpty()) {
        return;
    }

    const int row = selected.first().row();
    if (row < 0 || row >= m_module.sections.size()) {
        return;
    }

    updateSectionDetails(row);
    const auto& section = m_module.sections.at(row);
    m_hexView->setBytes(sectionBytes(section), section.pointerToRawData);
}

QByteArray MainWindow::sectionBytes(const SectionHeaderInfo& section) const
{
    BinaryReader reader(m_module.fileBytes);
    QByteArray bytes;
    if (section.sizeOfRawData == 0 || !reader.readBytes(section.pointerToRawData, section.sizeOfRawData, bytes)) {
        return {};
    }
    return bytes;
}

void MainWindow::exportTxt()
{
    exportReport(false);
}

void MainWindow::exportJson()
{
    exportReport(true);
}

void MainWindow::exportReport(bool json)
{
    if (!m_hasModule) {
        QMessageBox::information(this, "Експорт", "Спочатку відкрийте файл.");
        return;
    }

    const QString filter = json ? "JSON (*.json)" : "Text (*.txt)";
    const QString path = QFileDialog::getSaveFileName(this, "Експорт звіту", QString(), filter);
    if (path.isEmpty()) {
        return;
    }

    QString errorText;
    const bool ok = json
        ? ReportExporter::exportJson(m_module, path, errorText)
        : ReportExporter::exportTxt(m_module, path, errorText);
    if (!ok) {
        QMessageBox::critical(this, "Експорт", "Не вдалося зберегти звіт: " + errorText);
        return;
    }
    statusBar()->showMessage("Звіт збережено: " + path);
}

void MainWindow::showAbout()
{
    QMessageBox::about(this, "Про програму",
        "COFF Module Viewer\n\n"
        "Portable Qt 6 Widgets утиліта для аналізу COFF/PE модулів: "
        "структура файлу, заголовки, секції, imports, exports, hex-перегляд, "
        "валідація і звіти TXT/JSON.");
}
