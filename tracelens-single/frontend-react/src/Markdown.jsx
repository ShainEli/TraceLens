import { useMemo } from 'react';
import MarkdownIt from 'markdown-it';
import DOMPurify from 'dompurify';
import './markdown.css';

// LLM 结论 Markdown 渲染（对齐 Vue Markdown.vue 双保险：markdown-it + DOMPurify）。
const md = new MarkdownIt({ html: false, linkify: true, breaks: true });

export function Markdown({ content, style }) {
  const html = useMemo(() => {
    if (!content) return '';
    return DOMPurify.sanitize(md.render(String(content)), { USE_PROFILES: { html: true } });
  }, [content]);
  if (!content) return null;
  return <div className="tl-markdown" style={style} dangerouslySetInnerHTML={{ __html: html }} />;
}

export default Markdown;
