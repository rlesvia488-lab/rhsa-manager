import React from 'react'
import { go } from '../route.js'
import { Tabs } from '../components.jsx'
import Vault from './settings/Vault.jsx'
import Access from './settings/Access.jsx'
import Places from './settings/Places.jsx'
import Columns from './settings/Columns.jsx'
import RedHat from './settings/RedHat.jsx'
import Audit from './settings/Audit.jsx'

const TABS = [['vault', 'Vault'], ['access', 'SSH access'], ['places', 'Trigrams & environments'], ['columns', 'Excel columns'], ['redhat', 'Red Hat data & fix rules'], ['audit', 'Audit log']]

export default function Settings({ tab }) {
  return (
    <div>
      <div className="page-head"><h1>Settings</h1></div>
      <Tabs items={TABS} value={tab} onPick={(t) => go(`settings/${t}`)} />
      {tab === 'vault' && <Vault />}{tab === 'access' && <Access />}{tab === 'places' && <Places />}{tab === 'columns' && <Columns />}{tab === 'redhat' && <RedHat />}{tab === 'audit' && <Audit />}
    </div>
  )
}
