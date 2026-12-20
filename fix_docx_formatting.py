import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

# Load user's docx
input_path = 'CyberShield_AI_Paper (2).docx'
output_path = 'CyberShield_AI_Paper_Fixed.docx'

doc = docx.Document(input_path)

print('--- FIXING FORMULAS & IMAGE OVERLAPS ---')

# Helper to format paragraph
def format_p(p, before=4, after=4, line_spacing=1.05):
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    p.paragraph_format.line_spacing = line_spacing

# Helper to prevent paragraph from splitting
def keep_with_next(p):
    p.paragraph_format.keep_with_next = True

# 1. Check and clean up figure paragraphs
for i, p in enumerate(doc.paragraphs):
    has_img = any('graphic' in r._element.xml for r in p.runs)
    if has_img:
        # Image paragraph
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(8)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        
        # Caption paragraph is i+1
        if i + 1 < len(doc.paragraphs):
            caption_p = doc.paragraphs[i+1]
            caption_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            caption_p.paragraph_format.space_before = Pt(2)
            caption_p.paragraph_format.space_after = Pt(10)
            caption_p.paragraph_format.keep_with_next = False

# 2. Specific fix for Fig 3 and Fig 4 colliding
# Fig 3 image is at P[88], caption is at P[89]
# Fig 4 image is at P[90], caption is at P[91]
# Add spacing between Fig 3 caption and Fig 4 image
doc.paragraphs[89].paragraph_format.space_after = Pt(14)
doc.paragraphs[90].paragraph_format.space_before = Pt(10)

# Save repaired document
doc.save(output_path)
print(f'Saved fixed document to: {output_path}')
