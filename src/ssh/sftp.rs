use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::{self, DirBuilder, File},
    future::{Future, ready},
    io::{self, Write},
    os::{
        fd::AsFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileExt},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use russh::{Channel, server::Msg};
use russh_sftp::{
    protocol::{
        Attrs, Data, File as NameEntry, FileAttributes, Handle, Name, OpenFlags, SftpHandle,
        SftpString, Status, StatusCode,
    },
    server::{self, Handler, StatusReply},
};
use rustix::fs::{self as fs_at, AtFlags, CWD, Dir, Mode, OFlags, Timespec, Timestamps};
use tokio::io::{self as async_io, AsyncWriteExt};

const MAX_HANDLES: usize = 64;
const MAX_READ: u32 = 64 * 1024;
const DIRECTORY_BATCH: usize = 64;
const NONBLOCKING: OFlags = OFlags::CLOEXEC
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

enum OpenHandle {
    File { file: Arc<File>, append: bool },
    Directory(Arc<Mutex<Dir>>),
}

struct Filesystem {
    home: PathBuf,
    handles: HashMap<[u8; 8], OpenHandle>,
    next: u64,
}

pub(super) async fn serve(channel: Channel<Msg>, home: PathBuf) {
    // russh-sftp runs in a detached task. Its stream can finish without
    // closing the SSH channel, which still needs to send the exit status.
    let (stream, relay) = async_io::duplex(MAX_READ as usize);
    server::run(
        stream,
        Filesystem {
            home,
            handles: HashMap::new(),
            next: 0,
        },
    )
    .await;

    let (mut reader, writer) = channel.split();
    let (mut replies, mut requests) = async_io::split(relay);
    let receive = async move {
        let _ = async_io::copy(&mut reader.make_reader(), &mut requests).await;
        let _ = requests.shutdown().await;
    };
    let mut output = writer.make_writer();
    let send = async_io::copy(&mut replies, &mut output);
    tokio::pin!(send);
    let result = tokio::select! {
        result = &mut send => result,
        () = receive => send.await,
    };
    // Reply EOF means russh-sftp has dropped its stream and all replies
    // have been forwarded. Only now finish the SSH channel.
    if result.is_ok() {
        let _ = writer.exit_status(0).await;
        let _ = writer.eof().await;
    }
    let _ = writer.close().await;
}

impl Filesystem {
    fn path(&self, value: &SftpString) -> PathBuf {
        self.home.join(OsStr::from_bytes(value.as_bytes()))
    }

    fn reserve(&mut self) -> Result<[u8; 8], StatusReply> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("Too many open handles"));
        }
        self.next = self.next.checked_add(1).ok_or(StatusCode::Failure)?;
        Ok(self.next.to_be_bytes())
    }

    fn register(&mut self, id: u32, key: [u8; 8], value: OpenHandle) -> Handle {
        self.handles.insert(key, value);
        Handle {
            id,
            handle: SftpHandle::from(&key),
        }
    }

    fn file(&self, handle: &SftpHandle) -> Result<(Arc<File>, bool), StatusReply> {
        match self.handles.get(handle.as_bytes()) {
            Some(OpenHandle::File { file, append }) => Ok((Arc::clone(file), *append)),
            _ => Err(StatusCode::Failure.with_message("Invalid file handle")),
        }
    }
}

impl Handler for Filesystem {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let key = self.reserve()?;
        let path = self.path(&filename);
        let append = flags.contains(OpenFlags::APPEND);
        let open_flags = file_flags(flags)?;
        let mode = Mode::from_raw_mode(attrs.permissions.unwrap_or(0o666) & 0o777);
        let file = blocking(move || {
            let file = File::from(fs_at::open(path, open_flags, mode)?);
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a regular file",
                ));
            }
            Ok(file)
        })
        .await?;
        Ok(self.register(
            id,
            key,
            OpenHandle::File {
                file: Arc::new(file),
                append,
            },
        ))
    }

    fn close(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> impl Future<Output = Result<Status, Self::Error>> + Send {
        ready(
            self.handles
                .remove(handle.as_bytes())
                .map(|_| success(id))
                .ok_or_else(|| StatusCode::Failure.with_message("Invalid handle")),
        )
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let (file, _) = self.file(&handle)?;
        let data = blocking(move || {
            let mut data = vec![0; len.min(MAX_READ) as usize];
            let len = file.read_at(&mut data, offset)?;
            data.truncate(len);
            Ok(data)
        })
        .await?;
        if len != 0 && data.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let (file, append) = self.file(&handle)?;
        blocking(move || {
            if append {
                (&*file).write_all(&data)
            } else {
                file.write_all_at(&data, offset)
            }
        })
        .await?;
        Ok(success(id))
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let path = self.path(&path);
        let attrs =
            blocking(move || fs::metadata(path).map(|meta| FileAttributes::from(&meta))).await?;
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let path = self.path(&path);
        let attrs =
            blocking(move || fs::symlink_metadata(path).map(|meta| FileAttributes::from(&meta)))
                .await?;
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let attrs = match self.handles.get(handle.as_bytes()) {
            Some(OpenHandle::File { file, .. }) => {
                let file = Arc::clone(file);
                blocking(move || file.metadata().map(|meta| FileAttributes::from(&meta))).await?
            }
            Some(OpenHandle::Directory(dir)) => {
                let dir = Arc::clone(dir);
                blocking(move || {
                    let dir = dir
                        .lock()
                        .map_err(|_| io::Error::other("directory handle unavailable"))?;
                    Ok(attributes(&fs_at::fstat(dir.fd()?)?))
                })
                .await?
            }
            None => return Err(StatusCode::Failure.with_message("Invalid handle")),
        };
        Ok(Attrs { id, attrs })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = self.path(&path);
        blocking(move || set_path_attrs(&path, &attrs)).await?;
        Ok(success(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        match self.handles.get(handle.as_bytes()) {
            Some(OpenHandle::File { file, .. }) => {
                let file = Arc::clone(file);
                blocking(move || set_fd_attrs(&*file, &attrs)).await?;
            }
            Some(OpenHandle::Directory(dir)) => {
                let dir = Arc::clone(dir);
                blocking(move || {
                    let dir = dir
                        .lock()
                        .map_err(|_| io::Error::other("directory handle unavailable"))?;
                    set_fd_attrs(dir.fd()?, &attrs)
                })
                .await?;
            }
            None => return Err(StatusCode::Failure.with_message("Invalid handle")),
        }
        Ok(success(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let key = self.reserve()?;
        let path = self.path(&path);
        let dir = blocking(move || {
            let fd = fs_at::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(Dir::new(fd)?)
        })
        .await?;
        Ok(self.register(id, key, OpenHandle::Directory(Arc::new(Mutex::new(dir)))))
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(OpenHandle::Directory(dir)) = self.handles.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure.with_message("Invalid directory handle"));
        };
        let dir = Arc::clone(dir);
        let files = blocking(move || read_directory(&dir)).await?;
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        tokio::fs::remove_file(self.path(&path))
            .await
            .map_err(|error| status_error(&error))?;
        Ok(success(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = self.path(&path);
        blocking(move || {
            DirBuilder::new()
                .mode(attrs.permissions.unwrap_or(0o777) & 0o777)
                .create(path)
        })
        .await?;
        Ok(success(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        tokio::fs::remove_dir(self.path(&path))
            .await
            .map_err(|error| status_error(&error))?;
        Ok(success(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let path = tokio::fs::canonicalize(self.path(&path))
            .await
            .map_err(|error| status_error(&error))?;
        Ok(path_name(id, &path))
    }

    async fn rename(
        &mut self,
        id: u32,
        from: SftpString,
        to: SftpString,
    ) -> Result<Status, Self::Error> {
        let from = self.path(&from);
        let to = self.path(&to);
        blocking(move || rename(&from, &to)).await?;
        Ok(success(id))
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let target = tokio::fs::read_link(self.path(&path))
            .await
            .map_err(|error| status_error(&error))?;
        Ok(path_name(id, &target))
    }

    async fn symlink(
        &mut self,
        id: u32,
        target: SftpString,
        link: SftpString,
    ) -> Result<Status, Self::Error> {
        // OpenSSH sends the target first. Preserve a relative target verbatim.
        let link = self.path(&link);
        blocking(move || std::os::unix::fs::symlink(OsStr::from_bytes(target.as_bytes()), link))
            .await?;
        Ok(success(id))
    }
}

fn file_flags(flags: OpenFlags) -> Result<OFlags, StatusReply> {
    let write = flags.intersects(OpenFlags::WRITE | OpenFlags::APPEND);
    let access = match (flags.contains(OpenFlags::READ), write) {
        (true, true) => OFlags::RDWR,
        (true, false) => OFlags::RDONLY,
        (false, true) => OFlags::WRONLY,
        (false, false) => return Err(StatusCode::BadMessage.into()),
    };
    let mut result = access | NONBLOCKING;
    for (flag, option) in [
        (OpenFlags::CREATE, OFlags::CREATE),
        (OpenFlags::APPEND, OFlags::APPEND),
        (OpenFlags::TRUNCATE, OFlags::TRUNC),
        (OpenFlags::EXCLUDE, OFlags::EXCL),
    ] {
        if flags.contains(flag) {
            result |= option;
        }
    }
    if (!write && flags.contains(OpenFlags::TRUNCATE))
        || (flags.contains(OpenFlags::EXCLUDE) && !flags.contains(OpenFlags::CREATE))
    {
        return Err(StatusCode::BadMessage.into());
    }
    Ok(result)
}

fn read_directory(dir: &Mutex<Dir>) -> io::Result<Vec<NameEntry>> {
    let mut dir = dir
        .lock()
        .map_err(|_| io::Error::other("directory handle unavailable"))?;
    let mut files = Vec::new();
    while files.len() < DIRECTORY_BATCH {
        let Some(entry) = dir.read().transpose()? else {
            break;
        };
        match fs_at::statat(dir.fd()?, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => files.push(NameEntry::new(
                entry.file_name().to_bytes(),
                attributes(&stat),
            )),
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(files)
}

fn mode_bits(mode: impl Into<u32>) -> u32 {
    mode.into()
}

fn attributes(stat: &fs_at::Stat) -> FileAttributes {
    FileAttributes {
        size: u64::try_from(stat.st_size).ok(),
        uid: Some(stat.st_uid),
        gid: Some(stat.st_gid),
        permissions: Some(mode_bits(stat.st_mode)),
        atime: Some(u32::try_from(stat.st_atime).unwrap_or(0)),
        mtime: Some(u32::try_from(stat.st_mtime).unwrap_or(0)),
        ..FileAttributes::default()
    }
}

fn set_path_attrs(path: &Path, attrs: &FileAttributes) -> io::Result<()> {
    if let Some(size) = attrs.size {
        let file = fs_at::open(path, NONBLOCKING | OFlags::WRONLY, Mode::empty())?;
        fs_at::ftruncate(file, size)?;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        fs_at::chownat(
            CWD,
            path,
            attrs.uid.map(fs_at::Uid::from_raw),
            attrs.gid.map(fs_at::Gid::from_raw),
            AtFlags::empty(),
        )?;
    }
    if let Some(mode) = attrs.permissions {
        fs_at::chmodat(CWD, path, Mode::from_raw_mode(mode), AtFlags::empty())?;
    }
    if let Some(times) = timestamps(attrs) {
        fs_at::utimensat(CWD, path, &times, AtFlags::empty())?;
    }
    Ok(())
}

fn set_fd_attrs(fd: impl AsFd, attrs: &FileAttributes) -> io::Result<()> {
    if let Some(size) = attrs.size {
        fs_at::ftruncate(&fd, size)?;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        fs_at::fchown(
            &fd,
            attrs.uid.map(fs_at::Uid::from_raw),
            attrs.gid.map(fs_at::Gid::from_raw),
        )?;
    }
    if let Some(mode) = attrs.permissions {
        fs_at::fchmod(&fd, Mode::from_raw_mode(mode))?;
    }
    if let Some(times) = timestamps(attrs) {
        fs_at::futimens(&fd, &times)?;
    }
    Ok(())
}

fn timestamps(attrs: &FileAttributes) -> Option<Timestamps> {
    let timestamp = |time: u32| Timespec {
        tv_sec: time.into(),
        tv_nsec: 0,
    };
    Some(Timestamps {
        last_access: timestamp(attrs.atime?),
        last_modification: timestamp(attrs.mtime?),
    })
}

fn rename(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return Ok(fs_at::renameat_with(
        CWD,
        from,
        CWD,
        to,
        fs_at::RenameFlags::NOREPLACE,
    )?);

    #[cfg(not(target_os = "linux"))]
    match fs::symlink_metadata(to) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
        Err(error) => Err(error),
    }
}

fn success(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

fn path_name(id: u32, path: &Path) -> Name {
    Name {
        id,
        files: vec![NameEntry::dummy(path.as_os_str().as_bytes())],
    }
}

fn status_error(error: &io::Error) -> StatusReply {
    let code = match error.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        io::ErrorKind::Unsupported => StatusCode::OpUnsupported,
        _ => StatusCode::Failure,
    };
    code.with_message(error.to_string())
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, StatusReply> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| StatusCode::Failure)?
        .map_err(|error| status_error(&error))
}
