const {drafts}=require('./workspace.js')
process.stdout.write(JSON.stringify(drafts(process.argv[2])))
