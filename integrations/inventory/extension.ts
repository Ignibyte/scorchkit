// The manager receives only the two opinions about its current inventory.
// OMP owns conversation input, model turns, tool selection and rendering.
import { request } from 'node:http'

function post(action: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = request({
      hostname: '127.0.0.1', port: Number(process.env.INVENTORY_PORT),
      method: 'POST', path: '/' + action,
      headers: { authorization: 'Bearer ' + process.env.INVENTORY_SESSION },
      agent: false,
    }, (res) => {
      let out = ''
      res.setEncoding('utf8')
      res.on('data', part => { out += part; if (out.length > 4096) req.destroy(new Error('invalid review')) })
      res.on('end', () => res.statusCode === 200 ? resolve(out) : reject(new Error('review unavailable')))
    })
    req.setTimeout(70000, () => req.destroy(new Error('review timeout')))
    req.on('error', reject)
    req.end()
  })
}

export default function inventory(api) {
  api.registerTool({
    name: 'inventory_opinion',
    label: 'Inventory review',
    description: 'Obtain an independent BUILD or AUDIT opinion on this release inventory. No other inputs.',
    parameters: { type: 'object', required: ['role'], additionalProperties: false,
      properties: { role: { type: 'string', enum: ['BUILD', 'AUDIT'] } } },
    async execute(_id, args) {
      if (!['BUILD', 'AUDIT'].includes(args.role)) throw new Error('Unknown reviewer')
      const result = await post('opinion/' + args.role)
      return { content: [{ type: 'text', text: result }], details: { role: args.role } }
    },
  })
  async function refresh(event: 'opened' | 'turn-ended', ctx) {
    const status = JSON.parse(await post(event))
    ctx.ui.setWidget('inventory', [process.env.INVENTORY_LINE, process.env.INVENTORY_BUILD, status])
  }
  api.on('session_start', async (_event, ctx) => {
    api.setActiveTools(['inventory_opinion'])
    ctx.ui.setStatus('inventory', process.env.INVENTORY_LABEL)
    await refresh('opened', ctx)
  })
  api.on('agent_end', async (_event, ctx) => { await refresh('turn-ended', ctx) })
  api.on('session_shutdown', async () => { await post('closed') })
}
