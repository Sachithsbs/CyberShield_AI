import docx

doc = docx.Document('CyberShield_AI_Paper (2).docx')

with open('docx_analysis.txt', 'w', encoding='utf-8') as f:
    f.write('=== PARAGRAPHS WITH FORMULAS OR FIGURES ===\n')
    for i, p in enumerate(doc.paragraphs):
        text = p.text.strip()
        has_img = any('graphic' in r._element.xml for r in p.runs)
        img_str = '[IMAGE] ' if has_img else ''
        if has_img or any(k in text for k in ['v_t', 'v\'', 'X_t', 'X_padded', 'L =', 'tau', 'sigma', 'exp(', 'arg max', '||', 'P(y', 'Loss', 'Eq', 'Fig', '(', ')', '=']):
            f.write(f'P[{i}] {img_str}: {text}\n')
            
    f.write('\n=== DETAILED IMAGE RUN PROPERTIES ===\n')
    for i, p in enumerate(doc.paragraphs):
        for r_idx, r in enumerate(p.runs):
            if 'graphic' in r._element.xml:
                xml_str = r._element.xml
                is_anchor = 'wp:anchor' in xml_str
                is_inline = 'wp:inline' in xml_str
                f.write(f'Paragraph {i}, Run {r_idx}: XML length={len(xml_str)}\n')
                f.write(f'   Type: {"Floating (wp:anchor) -> OVERLAPPING RISK!" if is_anchor else "Inline (wp:inline)"}\n')
                prev_text = doc.paragraphs[i-1].text.strip() if i > 0 else ''
                next_text = doc.paragraphs[i+1].text.strip() if i < len(doc.paragraphs)-1 else ''
                f.write(f'   Surrounding: Before="{prev_text[:70]}", After="{next_text[:70]}"\n')

print('Analysis written to docx_analysis.txt')
