import './style.css'
import { mount } from './ui/app.ts'
import { mountContextWardChallenge } from './student-challenge.ts'

const root = document.getElementById('app')
if (root) {
  void mount(root as HTMLElement).then((lab) =>
    mountContextWardChallenge(document.getElementById('challenge') as HTMLElement, lab.showFullLab),
  )
}
