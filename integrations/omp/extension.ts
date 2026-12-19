// The interactive process can request only the bounded command vocabulary.
import { createConnection } from 'node:net'

function invoke(args: string): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(process.env.SK_SOCKET!)
    socket.setTimeout(90000, () => socket.destroy(new Error('deadline')))
    socket.on('error', reject)
    let result = ''
    socket.setEncoding('utf8')
    socket.on('data', (chunk) => {
      result += chunk
      if (result.length > 16384) socket.destroy(new Error('output limit'))
    })
    socket.on('end', () => {
      try {
        resolve(JSON.parse(result))
      } catch {
        reject(new Error('invalid response'))
      }
    })
    socket.write(args + '\n')
  })
}
export default function extension(api) {
  api.on('session_start', async (_event, ctx) => {
    api.setActiveTools([])
    ctx.ui.setStatus('scorch', 'ScorchKit · synthetic · /scorch doctor')
  })
  api.on('input', async () => ({ action: 'handled' }))
  api.registerCommand('scorch', {
    description:
      'Offline panel · doctor, models, review NAME [budget] [scenario], resume NAME, close NAME, status, agents, project, evidence, gaps, decisions, usage, report',
    handler: async (args, ctx) => {
      ctx.ui.setWidget('scorch', ['Replaying synthetic review…'])
      try {
        ctx.ui.setWidget('scorch', await invoke(args))
      } catch {
        ctx.ui.setWidget('scorch', ['Review unavailable'])
      }
    },
  })
}
