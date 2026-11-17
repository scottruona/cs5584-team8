import fs from 'node:fs';
import { app, BrowserWindow } from 'electron';
import path from 'node:path';
import started from 'electron-squirrel-startup';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { installExtension, REACT_DEVELOPER_TOOLS } from 'electron-devtools-installer'
import { registerRoute} from '@/lib/electron-router-dom'

// Handle creating/removing shortcuts on Windows when installing/uninstalling.
if (started) {
  app.quit();
}

const createWindow = () => {
  // Create the browser window.
  const mainWindow = new BrowserWindow({
    width: 800,
    height: 600,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
    },
  });

  // and load the index.html of the app.
  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) {
    mainWindow.loadURL(MAIN_WINDOW_VITE_DEV_SERVER_URL);
  } else {
    mainWindow.loadFile(
      path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`),
    );
  }

  // Open the DevTools.
  mainWindow.webContents.openDevTools();
};


// for monitoring process (execute on background)
let monitoringProcess: ChildProcessWithoutNullStreams | null = null;

function startMonitoring() {
  if (monitoringProcess) {
    return;
  }

  // from root/monitoring/
  const monitoringDirectory = path.resolve(
    app.getAppPath(),
    '..',
    'monitoring',
  );

  // for monitoring engine Python (prefers monitoring/.venv)
  const venvPython = process.platform === 'win32'
    ? path.join(monitoringDirectory, '.venv', 'Scripts', 'python.exe')
    : path.join(monitoringDirectory, '.venv', 'bin', 'python');
  const pythonCommand = fs.existsSync(venvPython)
    ? venvPython
    : (process.platform === 'win32' ? 'python' : 'python3');
  // Capture interface (env HOME_NET_IFACE, default Wi-Fi)
  const iface = process.env.HOME_NET_IFACE ?? 'Wi-Fi';

  // execute monitoring engine  (with interval option of monitor engine)
  monitoringProcess = spawn(
    pythonCommand,
    ['-m', 'home_net_monitor', '--interval', '5', '--iface', iface],
    {
      cwd: monitoringDirectory,
      env: {
        ...process.env,
        PYTHONPATH: path.join(monitoringDirectory, 'src'),
      },
      windowsHide: true,
      shell: false,
    },
  );


  // print monitoring engine status
  monitoringProcess.stdout.on('data', (data) => {
    console.log('[monitoring]', data.toString());
  });

  monitoringProcess.stderr.on('data', (data) => {
    console.error('[monitoring error]', data.toString());
  });

  monitoringProcess.on('exit', (exitCode) => {
    console.log(`Monitoring process exited: ${exitCode}`);
    monitoringProcess = null;
  });
}

// stop monitoring engine
function stopMonitoring() {
  monitoringProcess?.kill();
  monitoringProcess = null;
}



// This method will be called when Electron has finished
// initialization and is ready to create browser windows.
// Some APIs can only be used after this event occurs.
app.whenReady().then(() => {
  

  installExtension(REACT_DEVELOPER_TOOLS)
        .then((ext) => console.log(`Added Extension:  ${ext.name}`))
        .catch((err) => console.log('An error occurred: ', err));


  // when app begins, it executes monitoring engine process
  startMonitoring();
  
  createWindow();

  registerRoute({
    id: 'main',
    browserWindow: window,
    htmlFile: path.join(__dirname, '../index.html')
  })

  // On OS X it's common to re-create a window in the app when the
  // dock icon is clicked and there are no other windows open.
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

// Quit when all windows are closed, except on macOS. There, it's common
// for applications and their menu bar to stay active until the user quits
// explicitly with Cmd + Q.
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});


// Stop monitoring before quit app
app.on('before-quit', () => {
  stopMonitoring();
});



// In this file you can include the rest of your app's specific main process
// code. You can also put them in separate files and import them here.



