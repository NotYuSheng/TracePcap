import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/msw'
import { NetworkSettingsModal } from '../NetworkSettingsModal'

describe('NetworkSettingsModal', () => {
  it('starts from the defaults and says they match how the panels always behaved', () => {
    render(<NetworkSettingsModal show onHide={() => {}} onSave={vi.fn()} />)

    expect(screen.getByLabelText('Count by')).toHaveValue('SNAPSHOTS')
    expect(screen.getByLabelText('Number of captures')).toHaveValue(1)
    expect(screen.getByTestId('rule-preview')).toHaveTextContent('as soon as it is missing from the latest capture')
    expect(screen.getByTestId('rule-preview')).toHaveTextContent('This is the default')
  })

  it('saves a days rule', async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    const onHide = vi.fn()
    render(<NetworkSettingsModal show onHide={onHide} onSave={onSave} />)

    await userEvent.selectOptions(screen.getByLabelText('Count by'), 'DAYS')
    const days = screen.getByLabelText('Number of days')
    await userEvent.clear(days)
    await userEvent.type(days, '14')
    expect(screen.getByTestId('rule-preview')).toHaveTextContent('more than 14 days before the latest capture')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ inactivityMode: 'DAYS', inactivityThreshold: 14 }))
    expect(onHide).toHaveBeenCalled()
  })

  it('will not save zero or a fraction', async () => {
    render(<NetworkSettingsModal show onHide={() => {}} onSave={vi.fn()} />)
    const n = screen.getByLabelText('Number of captures')

    for (const bad of ['0', '2.5']) {
      await userEvent.clear(n)
      await userEvent.type(n, bad)
      expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    }
  })

  it('shows the network\'s current rule, and can reset it to the default', async () => {
    render(
      <NetworkSettingsModal
        show
        onHide={() => {}}
        initial={{ inactivityMode: 'SNAPSHOTS', inactivityThreshold: 3 }}
        onSave={vi.fn()}
      />
    )
    expect(screen.getByLabelText('Number of captures')).toHaveValue(3)

    await userEvent.click(screen.getByRole('button', { name: 'Reset to default' }))
    expect(screen.getByLabelText('Number of captures')).toHaveValue(1)
  })

  it('stays visible but greyed out, with the reason, when the caller may not change it (#915)', async () => {
    server.use(
      http.get('*/me', () =>
        HttpResponse.json({
          username: 'bob',
          authEnabled: true,
          admin: false,
          canManagePermissions: false,
          permissions: [
            {
              action: 'NETWORK_SETTINGS',
              label: 'Edit network settings',
              description: '',
              level: 'ADMIN',
              defaultLevel: 'ANALYST',
              allowed: false,
              reason: 'only admins can change this.',
            },
          ],
        })
      )
    )
    render(<NetworkSettingsModal show onHide={() => {}} onSave={vi.fn()} />)

    expect(await screen.findByTestId('settings-locked')).toHaveTextContent('only admins can change this')
    expect(screen.getByLabelText('Count by')).toBeDisabled()
    expect(screen.getByLabelText('Number of captures')).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('saves the volume-spike rule, in bytes (#429)', async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<NetworkSettingsModal show onHide={() => {}} onSave={onSave} />)
    const ratio = screen.getByLabelText('Times its usual')
    await userEvent.clear(ratio)
    await userEvent.type(ratio, '10')
    const min = screen.getByLabelText('And at least (MB)')
    await userEvent.clear(min)
    await userEvent.type(min, '5')
    expect(screen.getByTestId('spike-preview')).toHaveTextContent('10× its usual')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ volumeSpikeRatio: 10, volumeSpikeMinBytes: 5 * 1_048_576 }))
  })
})
