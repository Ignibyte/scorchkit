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
  api.on('input', async (event, ctx) => {
    // Unknown slash commands otherwise become chat prompts in OMP 19.8.4.
    const text = event.text.trim()
    if (/^\/scorch(?:[ \t]|$)/.test(text) || text === '/quit' || text === '/q') return
    // The pinned OMP API expects InputEventResult.handled before it starts a chat turn.
    ctx.ui.setWidget('scorch', [
      text.startsWith('/')
        ? 'Unknown command. Try /scorch doctor.'
        : 'Offline panel ready. Use /scorch commands here.',
      '/scorch doctor                     Check the installation',
      '/scorch review sample 8 refusal     Try a synthetic review',
      '/scorch status sample               Check an existing round',
    ])
    return { handled: true }
  })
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
