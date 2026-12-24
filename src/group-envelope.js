/* 群消息显示层清理（手机端）—— 与桌面端 src/client/group-envelope.ts 同口径：
 *
 * 只认插件投递的信封：以「【群 」开头且含「 · 来自 」；
 * 头部之后第一个 /^(?:群成员|成员)：/m 的行首起就是尾巴（成员表/公告/纪律/用法/协作对象），
 * 显示时整段隐藏，只留头部 + 干净正文。绝不改原文（去重、缓存都用原文）。
 */
export function groupEnvelopeTailStart(text) {
  if (typeof text !== 'string') return undefined
  if (!text.startsWith('【群 ') || !text.includes(' · 来自 ')) return undefined
  const headerEnd = text.indexOf('\n')
  if (headerEnd < 0) return undefined
  const marker = /^(?:群成员|成员)：/m.exec(text.slice(headerEnd + 1))
  if (marker === null) return undefined
  return headerEnd + 1 + marker.index
}

/** 显示用文本：命中群信封则去掉尾巴并去掉尾部空白；其它文本原样返回。 */
export function stripGroupEnvelopeTail(text) {
  const source = String(text == null ? '' : text)
  const tail = groupEnvelopeTailStart(source)
  if (tail === undefined) return source
  return source.slice(0, tail).replace(/\s+$/, '')
}
