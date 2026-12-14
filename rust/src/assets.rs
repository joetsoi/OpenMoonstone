use std::collections::hash_map::Entry::{Occupied, Vacant};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::string::String;

use ggez::graphics::Image;
use ggez::{filesystem, Context};

use crate::files::collide::{parse_collide_hit, CollisionBoxes};
use crate::files::{self, Background, Files, Terrain, TerrainFile};
use crate::objects::{ObjectsFile, TextureAtlas};
use crate::piv::PivImage;

pub struct Assets {
    pub piv: HashMap<String, PivImage>,
    pub terrain: HashMap<String, TerrainFile>,
    pub images: HashMap<String, Image>,
    pub atlases: HashMap<String, TextureAtlas>,
    pub files: Files,
    pub collide: Option<CollisionBoxes>,
}

impl Assets {
    pub fn new(ctx: &mut Context) -> Assets {
        let buffer = files::read(ctx, "/dos_files.ron");
        Assets {
            piv: HashMap::new(),
            terrain: HashMap::new(),
            images: HashMap::new(),
            atlases: HashMap::new(),
            files: ron::from_str(&buffer).unwrap(),
            collide: None,
        }
    }

    pub fn load_scene(&mut self, ctx: &mut Context, name: &str) {
        let filepath = self.files.scenes.get(name).unwrap();

        let mut file = ctx
            .fs
            .open(Path::new("/moonstone/").join(filepath))
            .unwrap();
        self.piv
            .insert(name.to_string(), PivImage::from_reader(&mut file).unwrap());
    }

    pub fn load_terrain(&mut self, ctx: &mut Context, name: &str) {
        let terrain = self.files.terrain.get(name).unwrap();

        let mut file = ctx
            .fs
            .open(Path::new("/moonstone/").join(&terrain.file))
            .unwrap();
        self.terrain.insert(
            name.to_string(),
            TerrainFile::from_reader(&mut file, terrain.terrain).unwrap(),
        );
    }

    pub fn load_texture_atlas(&mut self, ctx: &mut Context, name: &str) {
        let objects = self.files.objects.get(name).unwrap();

        let mut file = ctx
            .fs
            .open(Path::new("/moonstone/").join(&objects.file))
            .unwrap();
        let objects_file = ObjectsFile::from_reader(&mut file).unwrap();
        let texture_size = objects.texture_size;
        self.atlases.insert(
            name.to_string(),
            objects_file.to_texture_atlas(texture_size).unwrap(),
        );
    }

    pub fn load_collide_hit(&mut self, ctx: &mut Context) {
        let collide_file = &self.files.collide;
        let mut file = ctx
            .fs
            .open(Path::new("/moonstone/").join(&collide_file))
            .unwrap();
        let collision_boxes = parse_collide_hit(&mut file).unwrap();
        self.collide = Some(collision_boxes);
    }
}
