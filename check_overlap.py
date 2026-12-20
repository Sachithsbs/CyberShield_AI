import docx

doc = docx.Document('CyberShield_AI_Paper (2).docx')

with open('overlap_analysis.txt', 'w', encoding='utf-8') as f:
    f.write('--- TABLES ---\n')
    for t_idx, t in enumerate(doc.tables):
        f.write(f'Table {t_idx}: {len(t.rows)} rows x {len(t.columns)} cols\n')
        f.write(f'   Header: {t.rows[0].cells[0].text.strip()[:50]}\n')
        
    f.write('\n--- IMAGE CONTAINING PARAGRAPHS ---\n')
    for i, p in enumerate(doc.paragraphs):
        has_img = any('graphic' in r._element.xml for r in p.runs)
        if has_img:
            f.write(f'P[{i}]: Has Image\n')
            f.write(f'   Alignment: {p.alignment}\n')
            f.write(f'   SpaceBefore: {p.paragraph_format.space_before}\n')
            f.write(f'   SpaceAfter: {p.paragraph_format.space_after}\n')
            f.write(f'   LineSpacing: {p.paragraph_format.line_spacing}\n')
            if i > 0:
                f.write(f'   P[{i-1}] (Before): {doc.paragraphs[i-1].text.strip()[:60]}\n')
            if i < len(doc.paragraphs) - 1:
                f.write(f'   P[{i+1}] (After): {doc.paragraphs[i+1].text.strip()[:60]}\n')
            f.write('--------------------------------------------------\n')

print('Analysis written to overlap_analysis.txt')
