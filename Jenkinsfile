// ADR-010 Compliant Declarative Jenkins Pipeline (Managed Jenkins & Local Runners Only)
pipeline {
  agent any
  options { timestamps(); disableConcurrentBuilds() }
  stages {
    stage('Static, Lint & Contract Parity') {
      steps { sh 'python3 scripts/check.py --no-mutate' }
    }
    stage('PostgreSQL 18 Integration & Backup/Restore') {
      environment { AUTH_TEST_RACE = '1' }
      steps { sh 'python3 scripts/integration.py' }
    }
    stage('Guardrails, ADR Fitness & Supply Chain') {
      steps {
        sh 'python3 scripts/verify_adr_fitness.py'
        sh 'python3 evals/run_46_guardrails_audit.py --strict'
        sh 'python3 scripts/package.py && python3 scripts/verify_package.py'
      }
    }
  }
}

