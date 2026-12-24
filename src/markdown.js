/* 大肥鱼远控 —— 消息 Markdown 渲染
 *
 * 对齐桌面端 DSH 的常用 Markdown：GFM（表格/删除线/任务列表）、围栏代码块高亮、
 * 行内/块级 KaTeX 数学公式、链接外开。原始 HTML 一律转义（html:false）。
 * 这里是纯字符串渲染，不管 DOM；DOM 更新与滚动由 client.js 负责。
 */
import MarkdownIt from 'markdown-it'
import taskLists from 'markdown-it-task-lists'
import katex from 'katex'
import hljs from 'highlight.js/lib/common'
import texmath from 'markdown-it-texmath'

const md = new MarkdownIt({
  html: false,
  linkify: true,
  breaks: false,
  typographer: false,
})

// 只读任务清单（disabled checkbox），手机上点不动
md.use(taskLists, { enabled: false, label: false })
md.use(texmath, {
  engine: katex,
  delimiters: 'dollars',
  katexOptions: { throwOnError: false, strict: 'ignore' },
})

// 围栏代码块：highlight.js 高亮 + 语言标签 + 复制按钮
md.renderer.rules.fence = (tokens, idx) => {
  const token = tokens[idx]
  const info = String(token.info || '').trim()
  const lang = info.split(/\s+/)[0] || ''
  let body
  if (lang && hljs.getLanguage(lang)) {
    try {
      body = hljs.highlight(token.content, { language: lang, ignoreIllegals: true }).value
    } catch (_) {
      body = md.utils.escapeHtml(token.content)
    }
  } else {
    body = md.utils.escapeHtml(token.content)
  }
  const safeLang = md.utils.escapeHtml(lang || 'text')
  const cls = lang ? 'hljs language-' + safeLang : 'hljs'
  return '<div class="md-code-wrap">' +
    '<div class="md-code-head"><span class="md-code-lang">' + safeLang + '</span>' +
    '<button type="button" class="md-copy" data-role="md-copy">复制</button></div>' +
    '<pre class="md-code"><code class="' + cls + '">' + body + '</code></pre></div>\n'
}

// 链接：不加 target=_blank（Android WebView 默认不开多窗口）；点击由 MainActivity 的
// shouldOverrideUrlLoading 拦下并用系统浏览器打开 http/https/mailto，WebView 本身不导航走。
const defaultLinkOpen = md.renderer.rules.link_open || ((tokens, idx, options, env, self) => self.renderToken(tokens, idx, options))
md.renderer.rules.link_open = (tokens, idx, options, env, self) => {
  tokens[idx].attrSet('rel', 'noopener noreferrer')
  return defaultLinkOpen(tokens, idx, options, env, self)
}

// 表格：手机窄屏要能横向滚动
md.renderer.rules.table_open = () => '<div class="md-table-wrap"><table>\n'
md.renderer.rules.table_close = () => '</table></div>\n'

export function escapeHtml(text) {
  return String(text == null ? '' : text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

/** 把一段文本渲染成安全 HTML 字符串；解析异常时退回转义后的纯文本（保留换行）。 */
export function renderMarkdown(text) {
  const source = String(text == null ? '' : text)
  if (!source) return ''
  try {
    return md.render(source)
  } catch (e) {
    return '<p>' + escapeHtml(source).replace(/\r?\n/g, '<br>') + '</p>'
  }
}
