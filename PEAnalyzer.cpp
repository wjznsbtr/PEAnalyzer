#include "PEAnalyzer.h"

#include <QFileDialog>
#include <QMessagebox>
#include <QMap>

PEAnalyzer::PEAnalyzer(QWidget *parent)
    : QMainWindow(parent)
{
    
    ui.setupUi(this);
    
    
}

void PEAnalyzer::on_Open_File_btn_clicked()
{
    //弹窗选择文件
    QString filepath = QFileDialog::getOpenFileName(this, "选择PE文件", "", "PE Files (*.exe *.dll);;ALL Files(*)");
    if (filepath.isEmpty()) return;

    //打开文件
    if (m_file.isOpen())
    {
        if (m_mapBase)
        {
            m_file.unmap(m_mapBase);
            m_mapBase = nullptr;
        }
        m_file.close();
    }

    //读取文件
    m_file.setFileName(filepath);
    if (!m_file.open(QIODevice::ReadOnly))
    {
        QMessageBox::warning(this, "错误", "无法打开文件");
        return;
    }

    m_mapBase = m_file.map(0, m_file.size());
    if (!m_mapBase)
    {
        QMessageBox::warning(this, "错误", "文件映射失败！");
        m_file.close();
        return;
    }

    //清楚旧内容，输入新内容
    ui.textInfo->clear();
    ui.textInfo->append("成功加载文件，文件路径是: " + filepath + "\n");

    //初始化DosHeader和NtHeader，防止点击sections时出现空指针
    pDosHeader = (PIMAGE_DOS_HEADER)m_mapBase;
    //NT header偏移等于DOS header + e_lfanew
    pNtHeader = (PIMAGE_NT_HEADERS)(m_mapBase + pDosHeader->e_lfanew);
}

void PEAnalyzer::on_header_btn_clicked()
{
    if (m_mapBase == nullptr)
    {
        QMessageBox::warning(this, "警告", "请先打开文件");
        return;
    }
    //解析Dos header
    

    //检验dos头魔法数字是不是0x5A4D
    if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        ui.textInfo->append("错误，这不是一个有效的 PE 文件，(找不到 MZ 标志)！");
        return;
    }

    ui.textInfo->append("\n--- DOS Header ---");
    ui.textInfo->append(QString("Magic: %1").arg(pDosHeader->e_magic, 4, 16, QChar('0')).toUpper());
    ui.textInfo->append(QString("e_lfanew (Nt头偏移): %1 \n").arg(pDosHeader->e_lfanew, 8, 16, QChar('0')).toUpper());

    //解析NT header
    

    if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
    {
        ui.textInfo->append("错误，找不到PE标志！");
        return;
    }

    ui.textInfo->append("--- NT Headers ---");
    ui.textInfo->append(QString("Signature: %1").arg(pNtHeader->Signature, 8, 16, QChar('0')).toUpper());
    ui.textInfo->append(QString("文件节区数量 (NumberOfSections): " + QString::number(pNtHeader->FileHeader.NumberOfSections)));
    ui.textInfo->append(QString("程序入口点: %1").arg(pNtHeader->OptionalHeader.AddressOfEntryPoint, 8, 16, QChar('0')).toUpper());
    ui.textInfo->append(QString("镜像基址 (Image Base): %1").arg(pNtHeader->OptionalHeader.ImageBase, 8, 16, QChar('0')).toUpper());
}

void PEAnalyzer::on_sections_btn_clicked()
{
    if (m_mapBase == nullptr)
    {
        QMessageBox::warning(this, "警告", "请先打开文件");
        return;
    }

    ui.textInfo->append("\n--- Sections ---");
    WORD magic = pNtHeader->OptionalHeader.Magic;
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        pSection = IMAGE_FIRST_SECTION((PIMAGE_NT_HEADERS32)pNtHeader);
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        pSection = IMAGE_FIRST_SECTION((PIMAGE_NT_HEADERS64)pNtHeader);
    }
    else
    {
        ui.textInfo->append("未知 PE 格式！");
        return;
    }

    int sectionCount = pNtHeader->FileHeader.NumberOfSections;


    //修改：纯文字-》表格
    for (int i = 0; i < sectionCount; i++)
    {
        char name[9] = { 0 };
        memcpy(name, pSection->Name, 8);

        ui.textInfo->append(QString("[%1] %2").arg(i + 1).arg(name));
        ui.textInfo->append(QString("  VSize: %1").arg(pSection->Misc.VirtualSize, 8, 16, QChar('0')).toUpper());
        ui.textInfo->append(QString("  VAddr(RVA): %1").arg(pSection->VirtualAddress, 8, 16, QChar('0')).toUpper());
        ui.textInfo->append(QString("  RSize: %1").arg(pSection->SizeOfRawData, 8, 16, QChar('0')).toUpper());
        ui.textInfo->append(QString("  RAddr: %1").arg(pSection->PointerToRawData, 8, 16, QChar('0')).toUpper());

        pSection++;
    }


}

void PEAnalyzer::on_exports_btn_clicked()
{
    if (m_mapBase == nullptr || pNtHeader == nullptr)
    {
        QMessageBox::warning(this, "错误", "请打开并解析文件");
        return;
    }

    WORD magic = pNtHeader->OptionalHeader.Magic;
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        exportDir = ((PIMAGE_NT_HEADERS32)pNtHeader)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        exportDir = ((PIMAGE_NT_HEADERS64)pNtHeader)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    }
    else return;

    if (exportDir.VirtualAddress == 0 || exportDir.Size == 0)
    {
        ui.textInfo->append("\n--- 该文件没有导出表 ---");
        return;
    }


    DWORD exportFOA = RvaToFoa(exportDir.VirtualAddress);

    if (exportFOA == 0xFFFFFFFF || exportFOA == 0)
    {
        ui.textInfo->append("\n--- 导出表地址无效 ---");
        return;
    }

    pExport = (PIMAGE_EXPORT_DIRECTORY)(m_mapBase + exportFOA);

    ui.textInfo->append("\n--- Export Table ---");

    DWORD nameFOA = RvaToFoa(pExport->Name);
    if (nameFOA == 0xFFFFFFFF || nameFOA == 0)
    {
        ui.textInfo->append("无法解析dll名称");
        return;
    }
    char* dllName = (char*)(m_mapBase + nameFOA);
    ui.textInfo->append(QString("DLL Name: %1").arg(dllName));

    ui.textInfo->append(QString("导出函数总数: %1").arg(pExport->NumberOfFunctions));
    ui.textInfo->append(QString("按名称导出数: %1").arg(pExport->NumberOfNames));

    DWORD addrOfFunctionsFOA = RvaToFoa(pExport->AddressOfFunctions);
    DWORD addrOfNamesFOA = RvaToFoa(pExport->AddressOfNames);
    DWORD addrOfNameOrdinalsFOA = RvaToFoa(pExport->AddressOfNameOrdinals);

    if (addrOfFunctionsFOA == 0xFFFFFFFF || addrOfNamesFOA == 0xFFFFFFFF || addrOfNameOrdinalsFOA == 0xFFFFFFFF)
    {
        ui.textInfo->append("表地址无法解析");
        return;
    }

    PDWORD pEAT = (PDWORD)(m_mapBase + addrOfFunctionsFOA);
    PDWORD pENT = (PDWORD)(m_mapBase + addrOfNamesFOA);
    PWORD pEOT = (PWORD)(m_mapBase + addrOfNameOrdinalsFOA);

    ui.textInfo->append(QString("\n[序号] \t [RVA] \t [Function Name]"));

    for (DWORD i = 0; i < pExport->NumberOfNames; i++)
    {
        WORD ordinal = pEOT[i];
        //if (!isValidAddr(&pEAT[ordinal], sizeof(DWORD))) continue;
        DWORD functionRVA = pEAT[ordinal];

        DWORD nameFOA = RvaToFoa(pENT[i]);
        if (nameFOA == 0xFFFFFFFF || nameFOA == 0) continue;

        char* functionName = (char*)(m_mapBase + nameFOA);

        DWORD displayOrdinal = ordinal + pExport->Base;

        ui.textInfo->append(
            QString("[%1] \t %2 \t %3")
            .arg(displayOrdinal)
            .arg(functionRVA, 8, 16, QChar('0'))
            .arg(functionName));
    }
}

void PEAnalyzer::on_imports_btn_clicked()
{
    if (pNtHeader == nullptr || m_mapBase == nullptr)
    {
        QMessageBox::warning(this, "错误", "请先解析NT header或打开文件");
        return;
    }

    WORD magic = pNtHeader->OptionalHeader.Magic;
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        importDir = ((PIMAGE_NT_HEADERS32)pNtHeader)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        importDir = ((PIMAGE_NT_HEADERS64)pNtHeader)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    }
    else return;

    if (importDir.VirtualAddress == 0 || importDir.Size == 0)
    {
        ui.textInfo->append("\n该文件没有导入表");
        return;
    }

    DWORD importFOA = RvaToFoa(importDir.VirtualAddress);
    if (importFOA == 0 || importFOA == 0xFFFFFFFF)
    {
        ui.textInfo->append("\n导入表无效");
        return;
    }
    
    PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(m_mapBase + importFOA);
    ui.textInfo->append("\n--- Import Table ---");

    while (pImportDesc->Name != 0)
    {
        DWORD dllNameFOA = RvaToFoa(pImportDesc->Name);
        if (dllNameFOA == 0 || dllNameFOA == 0xFFFFFFFF)
        {
            return;
        }
        char* dllName = (char*)(m_mapBase + dllNameFOA);
        ui.textInfo->append(QString("\n[ DLL: %1]").arg(dllName));

        DWORD intRVA = pImportDesc->OriginalFirstThunk;
        if (intRVA == 0) intRVA = pImportDesc->FirstThunk;

        DWORD intFOA = RvaToFoa(intRVA);
        if (intFOA != 0xFFFFFFFF)
        {
            if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            {
                PIMAGE_THUNK_DATA32 pThunk32 = (PIMAGE_THUNK_DATA32)(m_mapBase + intFOA);
                ui.textInfo->append(QString("\n[Ordinal] \t [Function Name]"));
                while (pThunk32->u1.AddressOfData != 0)
                {
                    if (pThunk32->u1.Ordinal & IMAGE_ORDINAL_FLAG32)
                    {
                        ui.textInfo->append(QString(" - (按序号) %1").arg(pThunk32->u1.Ordinal & 0xFFFF));
                    }
                    else
                    {
                        DWORD nameFOA = RvaToFoa(pThunk32->u1.AddressOfData);
                        if (nameFOA != 0)
                        {
                            PIMAGE_IMPORT_BY_NAME pName = (PIMAGE_IMPORT_BY_NAME)(m_mapBase + nameFOA);
                            ui.textInfo->append(QString(" - %1").arg((char*)pName->Name));
                        }
                    }
                    pThunk32++;
                }
            }
            else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            {
                PIMAGE_THUNK_DATA64 pThunk64 = (PIMAGE_THUNK_DATA64)(m_mapBase + intFOA);
                while (pThunk64->u1.AddressOfData != 0)
                {
                    if (pThunk64->u1.Ordinal & IMAGE_ORDINAL_FLAG64)
                    {
                        ui.textInfo->append(QString(" - (按序号) %1").arg(pThunk64->u1.Ordinal & 0xFFFF));
                    }
                    else
                    {
                        DWORD nameFOA = RvaToFoa(pThunk64->u1.AddressOfData);
                        if (nameFOA != 0)
                        {
                            PIMAGE_IMPORT_BY_NAME pName = (PIMAGE_IMPORT_BY_NAME)(m_mapBase + nameFOA);
                            ui.textInfo->append(QString(" - %1").arg((char*)pName->Name));
                        }
                    }
                    pThunk64++;
                }
            }
        }
        pImportDesc++;
    }
}

DWORD PEAnalyzer::RvaToFoa(DWORD rva)
{
    if (pNtHeader == nullptr || m_mapBase == nullptr)
    {
        QMessageBox::warning(this, "错误", "请先解析NT header或打开文件");
        return 0;
    }

    WORD magic = pNtHeader->OptionalHeader.Magic;
    pSection = nullptr;

    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        pSection = IMAGE_FIRST_SECTION((PIMAGE_NT_HEADERS32)pNtHeader);
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        pSection = IMAGE_FIRST_SECTION((PIMAGE_NT_HEADERS64)pNtHeader);
    }
    else
    {
        return 0;
    }

    int sectionCount = pNtHeader->FileHeader.NumberOfSections;

    for (int i = 0; i < sectionCount; i++)
    {
        DWORD sectionRVA = pSection->VirtualAddress;
        DWORD sectionSize = pSection->Misc.VirtualSize;
        if (sectionSize == 0)
        {
            sectionSize = pSection->SizeOfRawData;
        }

        if (rva >= sectionRVA && rva < (sectionRVA + sectionSize))
        {
            DWORD Foa = rva - sectionRVA + pSection->PointerToRawData;
            return Foa;
        }

        pSection++;
    }
    return rva;
}

PEAnalyzer::~PEAnalyzer()
{}

