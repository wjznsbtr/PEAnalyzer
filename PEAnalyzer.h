#pragma once

#include <QtWidgets/QMainWindow>
#include <QFile>
#include <windows.h>
#include "ui_PEAnalyzer.h"

class PEAnalyzer : public QMainWindow
{
    Q_OBJECT

public:
    PEAnalyzer(QWidget *parent = nullptr);
    ~PEAnalyzer();

public slots:
    void on_Open_File_btn_clicked();
    void on_header_btn_clicked();
    void on_sections_btn_clicked();
    void on_exports_btn_clicked();
    void on_imports_btn_clicked();

 private:
    Ui::PEAnalyzerClass ui;

    DWORD RvaToFoa(DWORD rva);
    bool isValidAddr(void* ptr, size_t checkSize);

    QFile m_file;
    uchar* m_mapBase = nullptr;
    qint64 filesize = m_file.size();
    PIMAGE_DOS_HEADER pDosHeader = nullptr;
    PIMAGE_NT_HEADERS pNtHeader = nullptr;
    PIMAGE_SECTION_HEADER pSection = nullptr;
    PIMAGE_EXPORT_DIRECTORY pExport = nullptr;
    IMAGE_DATA_DIRECTORY exportDir;
    IMAGE_DATA_DIRECTORY importDir;
};

